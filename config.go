package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Config is the collector's JSON config file. It holds the SNMP credentials and the collector's token,
// so it is written with mode 0600 and the collector warns when anyone else can read it.
type Config struct {
	// Server is the Nuvochart address, https://app.nuvochart.com by default.
	Server string `json:"server"`
	// Token is the collector's push-only token, written by "enrol". It can post reports for one
	// connection and nothing else.
	Token string `json:"token,omitempty"`
	// Seeds are the first devices to read (core switches, for example).
	Seeds []string `json:"seeds"`
	// Allow lists the ranges the collector may follow neighbors into. Empty = read the seeds only.
	Allow []string `json:"allow"`
	// Exclude wins over Allow.
	Exclude     []string     `json:"exclude,omitempty"`
	MaxDevices  int          `json:"max_devices,omitempty"`
	Concurrency int          `json:"concurrency,omitempty"`
	TimeoutSecs int          `json:"timeout_seconds,omitempty"`
	Retries     int          `json:"retries,omitempty"`
	Port        int          `json:"port,omitempty"`
	Credentials []Credential `json:"credentials"`
	// AllowLegacy permits SNMPv3 with MD5/DES or without privacy, for old gear. Off by default.
	AllowLegacy bool `json:"allow_legacy,omitempty"`

	allow   []netip.Prefix
	exclude []netip.Prefix
}

// Credential is one SNMP profile. The collector tries them in order on each device and remembers
// which one worked. A value written as "env:NAME" is read from that environment variable.
type Credential struct {
	Name           string `json:"name"`
	Version        string `json:"version"` // "3" or "2c"
	Community      string `json:"community,omitempty"`
	Username       string `json:"username,omitempty"`
	AuthProtocol   string `json:"auth_protocol,omitempty"` // SHA, SHA224, SHA256, SHA384, SHA512 (MD5 with allow_legacy)
	AuthPassphrase string `json:"auth_passphrase,omitempty"`
	PrivProtocol   string `json:"priv_protocol,omitempty"` // AES, AES192, AES256, AES192C, AES256C (DES with allow_legacy)
	PrivPassphrase string `json:"priv_passphrase,omitempty"`
}

const (
	defaultServer      = "https://app.nuvochart.com"
	defaultMaxDevices  = 500
	hardMaxDevices     = 1000
	defaultConcurrency = 8
)

func sampleConfig() Config {
	return Config{
		Server: defaultServer,
		Seeds:  []string{"10.0.0.1"},
		Allow:  []string{"10.0.0.0/16"},
		Credentials: []Credential{
			{Name: "v3", Version: "3", Username: "nuvochart", AuthProtocol: "SHA256", AuthPassphrase: "env:NC_SNMP_AUTH", PrivProtocol: "AES", PrivPassphrase: "env:NC_SNMP_PRIV"},
		},
		MaxDevices:  defaultMaxDevices,
		Concurrency: defaultConcurrency,
		TimeoutSecs: 3,
		Retries:     1,
	}
}

func loadConfig(path string) (*Config, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		warnf("%s can be read by other users on this machine. Run: chmod 600 %s", path, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, c.validate()
}

func (c *Config) validate() error {
	if c.Server == "" {
		c.Server = defaultServer
	}
	u, err := url.Parse(c.Server)
	if err != nil || u.Host == "" {
		return fmt.Errorf("server %q is not a URL", c.Server)
	}
	host := u.Hostname()
	if u.Scheme != "https" && !(u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1")) {
		return errors.New("server must be an https:// address")
	}
	c.Server = strings.TrimRight(u.Scheme+"://"+u.Host, "/")
	if len(c.Seeds) == 0 {
		return errors.New("add at least one seed device")
	}
	if len(c.Credentials) == 0 {
		return errors.New("add at least one SNMP credential profile")
	}
	for i := range c.Credentials {
		if err := c.Credentials[i].check(c.AllowLegacy); err != nil {
			return fmt.Errorf("credential %q: %w", c.Credentials[i].Name, err)
		}
	}
	c.allow, err = prefixes(c.Allow)
	if err != nil {
		return fmt.Errorf("allow: %w", err)
	}
	c.exclude, err = prefixes(c.Exclude)
	if err != nil {
		return fmt.Errorf("exclude: %w", err)
	}
	if c.MaxDevices <= 0 {
		c.MaxDevices = defaultMaxDevices
	}
	if c.MaxDevices > hardMaxDevices {
		c.MaxDevices = hardMaxDevices
	}
	if c.Concurrency <= 0 || c.Concurrency > 32 {
		c.Concurrency = defaultConcurrency
	}
	if c.TimeoutSecs <= 0 || c.TimeoutSecs > 30 {
		c.TimeoutSecs = 3
	}
	if c.Retries < 0 || c.Retries > 3 {
		c.Retries = 1
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = 161
	}
	return nil
}

func prefixes(in []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if !strings.Contains(s, "/") {
			if a, err := netip.ParseAddr(s); err == nil {
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
				continue
			}
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address range such as 10.0.0.0/16", s)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// mayFollow: a discovered neighbor is read only when it is inside Allow and not inside Exclude.
func (c *Config) mayFollow(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range c.exclude {
		if p.Contains(a) {
			return false
		}
	}
	for _, p := range c.allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (c *Config) excluded(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range c.exclude {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// present: set in the file, or an env: reference (checked when the collector runs, see checkSecrets).
func present(v string) bool { return strings.HasPrefix(v, "env:") || v != "" }

// checkSecrets: every env: reference used by a credential is set. Enrol doesn't need them, run does.
func (c *Config) checkSecrets() error {
	for _, cr := range c.Credentials {
		for _, v := range []string{cr.Community, cr.AuthPassphrase, cr.PrivPassphrase} {
			if name, ok := strings.CutPrefix(v, "env:"); ok && os.Getenv(name) == "" {
				return fmt.Errorf("credential %q reads %s from the environment, but it is not set", cr.Name, name)
			}
		}
	}
	return nil
}

func secretValue(v string) string {
	if name, ok := strings.CutPrefix(v, "env:"); ok {
		return os.Getenv(name)
	}
	return v
}

func (cr *Credential) check(legacy bool) error {
	switch cr.Version {
	case "2c":
		if !present(cr.Community) {
			return errors.New("community is empty")
		}
	case "3":
		if cr.Username == "" {
			return errors.New("username is empty")
		}
		auth := strings.ToUpper(cr.AuthProtocol)
		priv := strings.ToUpper(cr.PrivProtocol)
		if auth == "" || !present(cr.AuthPassphrase) {
			return errors.New("SNMPv3 needs auth_protocol and auth_passphrase")
		}
		if (auth == "MD5" || priv == "DES" || priv == "") && !legacy {
			return errors.New("MD5, DES and no privacy are weak; use SHA256 + AES, or set allow_legacy for old devices")
		}
		if priv != "" && !present(cr.PrivPassphrase) {
			return errors.New("priv_passphrase is empty")
		}
	default:
		return errors.New(`version must be "3" or "2c"`)
	}
	return nil
}

// saveConfig writes the file with mode 0600, through a temp file so a crash never leaves half a config.
func saveConfig(path string, c *Config) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".collector-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
