package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

// A made-up network: core (10.0.0.1) sees access-1 (10.0.0.11) over LLDP, an outside router
// (192.0.2.1) over LLDP, and a phone (10.0.5.21) over CDP. access-1 sees the core back.
func str(oid, v string) Var { return Var{OID: oid, Type: gosnmp.OctetString, Value: []byte(v)} }
func raw(oid string, b ...byte) Var {
	return Var{OID: oid, Type: gosnmp.OctetString, Value: b}
}
func num(oid string, n int) Var { return Var{OID: oid, Type: gosnmp.Integer, Value: n} }

var devices = map[string][]Var{
	"10.0.0.1": {
		str(".1.3.6.1.2.1.1.1.0", "Cisco IOS Software, C9300-48P"),
		str(".1.3.6.1.2.1.1.5.0", "core-sw1"),
		str(".1.3.6.1.2.1.31.1.1.1.1.49", "Gi1/0/49"),
		str(".1.3.6.1.2.1.31.1.1.1.1.50", "Gi1/0/50"),
		str(".1.3.6.1.2.1.31.1.1.1.1.10", "Gi1/0/10"),
		str(".1.0.8802.1.1.2.1.3.7.1.3.49", "Gi1/0/49"),
		raw(".1.0.8802.1.1.2.1.4.1.1.5.0.49.1", 0x00, 0x11, 0x22, 0x33, 0x44, 0x55),
		num(".1.0.8802.1.1.2.1.4.1.1.6.0.49.1", 5),
		str(".1.0.8802.1.1.2.1.4.1.1.7.0.49.1", "Gi1/0/48"),
		str(".1.0.8802.1.1.2.1.4.1.1.9.0.49.1", "access-sw1"),
		str(".1.0.8802.1.1.2.1.4.1.1.10.0.49.1", "Cisco IOS Software, C9200L-24P"),
		raw(".1.0.8802.1.1.2.1.4.1.1.12.0.49.1", 0x20, 0x00),
		num(".1.0.8802.1.1.2.1.4.2.1.3.0.49.1.1.4.10.0.0.11", 2),
		str(".1.0.8802.1.1.2.1.4.1.1.9.0.50.2", "isp-router"),
		str(".1.0.8802.1.1.2.1.4.1.1.7.0.50.2", "ge-0/0/1"),
		raw(".1.0.8802.1.1.2.1.4.1.1.12.0.50.2", 0x08, 0x00),
		num(".1.0.8802.1.1.2.1.4.2.1.3.0.50.2.1.4.192.0.2.1", 2),
		raw(".1.3.6.1.4.1.9.9.23.1.2.1.1.4.10.1", 10, 0, 5, 21),
		str(".1.3.6.1.4.1.9.9.23.1.2.1.1.6.10.1", "SEP001122334455"),
		str(".1.3.6.1.4.1.9.9.23.1.2.1.1.7.10.1", "Port 1"),
		str(".1.3.6.1.4.1.9.9.23.1.2.1.1.8.10.1", "Cisco IP Phone 8845"),
		raw(".1.3.6.1.4.1.9.9.23.1.2.1.1.9.10.1", 0x00, 0x00, 0x04, 0x90),
	},
	"10.0.0.11": {
		str(".1.3.6.1.2.1.1.1.0", "Cisco IOS Software, C9200L-24P"),
		str(".1.3.6.1.2.1.1.5.0", "access-sw1"),
		str(".1.0.8802.1.1.2.1.3.7.1.3.48", "Gi1/0/48"),
		str(".1.0.8802.1.1.2.1.4.1.1.9.0.48.1", "core-sw1"),
		str(".1.0.8802.1.1.2.1.4.1.1.7.0.48.1", "Gi1/0/49"),
		num(".1.0.8802.1.1.2.1.4.2.1.3.0.48.1.1.4.10.0.0.1", 2),
	},
	// The phone answers nothing (no SNMP): it shows up as an error, and on the diagram from CDP.
}

type fakeSession struct {
	vars   []Var
	closed *bool
}

func (f fakeSession) Get(oids []string) ([]Var, error) {
	var out []Var
	for _, o := range oids {
		for _, v := range f.vars {
			if v.OID == o {
				out = append(out, v)
			}
		}
	}
	return out, nil
}

func (f fakeSession) Walk(root string) ([]Var, error) {
	var out []Var
	for _, v := range f.vars {
		if strings.HasPrefix(v.OID, root+".") {
			out = append(out, v)
		}
	}
	return out, nil
}

func (f fakeSession) WalkLimit(root string, max, _ int) ([]Var, bool, error) {
	all, err := f.Walk(root)
	if len(all) > max {
		return all[:max], true, err
	}
	return all, false, err
}

func (f fakeSession) Close() { *f.closed = true }

type fakeNet struct {
	mu     sync.Mutex
	dialed []string
	// password that works; anything else times out like a wrong SNMPv3 key does
	good string
}

func (n *fakeNet) dial(host string, _ int, cred Credential, _ time.Duration, _ int) (Session, error) {
	n.mu.Lock()
	n.dialed = append(n.dialed, host+"/"+cred.Name)
	n.mu.Unlock()
	vars, ok := devices[host]
	if !ok || secretValue(cred.AuthPassphrase) != n.good {
		return fakeSession{closed: new(bool)}, nil // answers nothing
	}
	return fakeSession{vars: vars, closed: new(bool)}, nil
}

func testConfig(allow ...string) *Config {
	c := sampleConfig()
	c.Seeds = []string{"10.0.0.1"}
	c.Allow = allow
	c.Credentials = []Credential{
		{Name: "old", Version: "3", Username: "u", AuthProtocol: "SHA256", AuthPassphrase: "wrong-pass", PrivProtocol: "AES", PrivPassphrase: "p"},
		{Name: "good", Version: "3", Username: "u", AuthProtocol: "SHA256", AuthPassphrase: "right-pass", PrivProtocol: "AES", PrivPassphrase: "p"},
	}
	if err := c.validate(); err != nil {
		panic(err)
	}
	return &c
}

func quiet(string, ...any) {}

func hosts(r *Report) []string {
	var out []string
	for _, w := range r.Walks {
		out = append(out, w.Host)
	}
	return out
}

func TestCrawlFollowsNeighborsInsideAllowOnly(t *testing.T) {
	net := &fakeNet{good: "right-pass"}
	r := crawl(context.Background(), testConfig("10.0.0.0/16"), net.dial, quiet)
	if got := strings.Join(hosts(r), ","); got != "10.0.0.1,10.0.0.11" {
		t.Fatalf("walked %s", got)
	}
	for _, d := range net.dialed {
		if strings.HasPrefix(d, "192.0.2.1/") {
			t.Fatal("followed a neighbor outside allow")
		}
	}
	if len(r.Errors) != 1 || r.Errors[0].Host != "10.0.5.21" {
		t.Fatalf("errors %+v", r.Errors)
	}
}

func TestEmptyAllowReadsSeedsOnly(t *testing.T) {
	net := &fakeNet{good: "right-pass"}
	r := crawl(context.Background(), testConfig(), net.dial, quiet)
	if got := strings.Join(hosts(r), ","); got != "10.0.0.1" {
		t.Fatalf("walked %s", got)
	}
}

func TestExcludeWinsAndMaxDevices(t *testing.T) {
	c := testConfig("10.0.0.0/16")
	c.Exclude = []string{"10.0.0.11"}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	net := &fakeNet{good: "right-pass"}
	if got := strings.Join(hosts(crawl(context.Background(), c, net.dial, quiet)), ","); got != "10.0.0.1" {
		t.Fatalf("walked %s", got)
	}
	c = testConfig("10.0.0.0/8")
	c.MaxDevices = 1
	if got := len(crawl(context.Background(), c, (&fakeNet{good: "right-pass"}).dial, quiet).Walks); got != 1 {
		t.Fatalf("max_devices ignored: %d", got)
	}
}

func TestCredentialFallback(t *testing.T) {
	net := &fakeNet{good: "right-pass"}
	r := crawl(context.Background(), testConfig(), net.dial, quiet)
	if len(r.Walks) != 1 || !strings.Contains(strings.Join(net.dialed, " "), "10.0.0.1/old 10.0.0.1/good") {
		t.Fatalf("dialed %v", net.dialed)
	}
	r = crawl(context.Background(), testConfig(), (&fakeNet{good: "nope"}).dial, quiet)
	if len(r.Walks) != 0 || len(r.Errors) != 1 {
		t.Fatalf("wrong credentials should fail cleanly: %+v", r)
	}
}

func TestNeighborAddrs(t *testing.T) {
	got := strings.Join(neighborAddrs(devices["10.0.0.1"]), ",")
	if got != "10.0.0.11,10.0.5.21,192.0.2.1" {
		t.Fatalf("got %s", got)
	}
}

// The walk text is exactly what Nuvochart reads (its own tests parse this same golden file).
func TestFormatMatchesGolden(t *testing.T) {
	var b strings.Builder
	for _, v := range devices["10.0.0.1"] {
		b.WriteString(formatVar(v))
		b.WriteByte('\n')
	}
	want, err := os.ReadFile("testdata/core-walk.txt")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile("testdata/core-walk.txt", []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if b.String() != string(want) {
		t.Fatalf("format changed:\n%s", b.String())
	}
}

func TestFormatVar(t *testing.T) {
	cases := map[string]Var{
		`.1.3.6.1.2.1.1.5.0 = STRING: "sw1"`:                              {OID: "1.3.6.1.2.1.1.5.0", Type: gosnmp.OctetString, Value: []byte("sw1\x00")},
		`.1.3.6.1.2.1.1.1.0 = STRING: "line one line two"`:                {OID: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.OctetString, Value: []byte("line one\nline two")},
		`.1.0.8802.1.1.2.1.4.1.1.7.0.1.1 = Hex-STRING: 00 1A 2B 3C 4D 5E`: {OID: ".1.0.8802.1.1.2.1.4.1.1.7.0.1.1", Type: gosnmp.OctetString, Value: []byte{0, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e}},
		`.1.3.6.1.4.1.9.9.23.1.2.1.1.9.1.1 = Hex-STRING: 00 00 00 29`:     {OID: ".1.3.6.1.4.1.9.9.23.1.2.1.1.9.1.1", Type: gosnmp.OctetString, Value: []byte{0, 0, 0, 0x29}},
		`.1.0.8802.1.1.2.1.4.1.1.6.0.1.1 = INTEGER: 7`:                    {OID: ".1.0.8802.1.1.2.1.4.1.1.6.0.1.1", Type: gosnmp.Integer, Value: 7},
		``: {OID: ".1.3.6.1.2.1.1.5.0", Type: gosnmp.NoSuchObject},
	}
	for want, v := range cases {
		if got := formatVar(v); got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
}

func TestConfigRules(t *testing.T) {
	c := testConfig()
	c.Server = "http://app.nuvochart.com"
	if err := c.validate(); err == nil {
		t.Fatal("plain http to a remote server must be refused")
	}
	c = testConfig()
	c.Credentials = []Credential{{Name: "weak", Version: "3", Username: "u", AuthProtocol: "MD5", AuthPassphrase: "x", PrivProtocol: "DES", PrivPassphrase: "y"}}
	if err := c.validate(); err == nil {
		t.Fatal("MD5/DES must need allow_legacy")
	}
	c.AllowLegacy = true
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NC_TEST_COMMUNITY", "s3cret")
	c = testConfig()
	c.Credentials = []Credential{{Name: "v2", Version: "2c", Community: "env:NC_TEST_COMMUNITY"}}
	if err := c.validate(); err != nil || secretValue(c.Credentials[0].Community) != "s3cret" {
		t.Fatal("env: values should be read from the environment", err)
	}
}

func TestConfigSavedPrivate(t *testing.T) {
	path := t.TempDir() + "/c.json"
	c := sampleConfig()
	c.Token = "ncc_x"
	if err := saveConfig(path, &c); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info.Mode().Perm(), err)
	}
	c2, err := loadConfig(path)
	if err != nil {
		t.Fatal("enrol must work without the SNMP secrets in the environment: ", err)
	}
	if c2.Token != "ncc_x" {
		t.Fatal("token not kept")
	}
	if err := c2.checkSecrets(); err == nil {
		t.Fatal("run must refuse when an env: secret is missing")
	}
}

// No device answered: the report still has "walks": [], so the server explains why (it refused null).
func TestEmptyReportHasWalksList(t *testing.T) {
	r := crawl(context.Background(), testConfig(), (&fakeNet{good: "nope"}).dial, quiet)
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"walks":[]`) {
		t.Fatalf("got %s", raw)
	}
}

// A device that stops answering part way: what was read is kept, and the report says it is partial.
type stallSession struct{ fakeSession }

func (s stallSession) Walk(root string) ([]Var, error) {
	if strings.HasPrefix(root, ".1.0.8802.1.1.2.1.4.2") {
		return nil, errors.New("request timeout (after 1 retries)")
	}
	return s.fakeSession.Walk(root)
}

func TestPartialReadIsReported(t *testing.T) {
	dial := func(host string, _ int, _ Credential, _ time.Duration, _ int) (Session, error) {
		return stallSession{fakeSession{vars: devices[host], closed: new(bool)}}, nil
	}
	r := crawl(context.Background(), testConfig(), dial, quiet)
	if len(r.Walks) != 1 || !strings.Contains(r.Walks[0].Text, "access-sw1") {
		t.Fatalf("what was read before the stall must be sent: %+v", r.Walks)
	}
	if len(r.Errors) != 1 || !strings.Contains(r.Errors[0].Message, "read only in part: LLDP-MIB") {
		t.Fatalf("errors %+v", r.Errors)
	}
	if strings.Contains(r.Walks[0].Text, ".1.3.6.1.4.1.9.9.23") {
		t.Fatal("kept asking after the device stopped answering")
	}
}

// Ports without a neighbor are not sent: a 48-port switch sends the names of its uplinks only.
func TestTrimInterfaces(t *testing.T) {
	vars := append([]Var{}, devices["10.0.0.1"]...)
	for p := 1; p <= 48; p++ {
		vars = append(vars, str(fmt.Sprintf(".1.3.6.1.2.1.2.2.1.2.%d", p+100), "unused"), str(fmt.Sprintf(".1.0.8802.1.1.2.1.3.7.1.3.%d", p+100), "unused"))
	}
	got := trimInterfaces(vars, nil)
	if len(got) != len(devices["10.0.0.1"]) {
		t.Fatalf("kept %d of %d values, want the %d with neighbors", len(got), len(vars), len(devices["10.0.0.1"]))
	}
	for _, v := range got {
		if s, _ := v.Value.([]byte); string(s) == "unused" {
			t.Fatal("kept a port with no neighbor")
		}
	}
}
