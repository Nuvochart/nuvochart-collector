package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

// The only things the collector reads. Every request is a GET or GETNEXT/GETBULK under these roots
// (and the routing ones in routing.go), nothing is ever SET.
var (
	oidSysDescr = ".1.3.6.1.2.1.1.1.0"
	oidSysName  = ".1.3.6.1.2.1.1.5.0"
	walkRoots   = []string{
		".1.3.6.1.2.1.31.1.1.1.1",       // IF-MIB ifName
		".1.3.6.1.2.1.2.2.1.2",          // IF-MIB ifDescr
		".1.0.8802.1.1.2.1.3.3",         // LLDP-MIB lldpLocSysName
		".1.0.8802.1.1.2.1.3.7.1.3",     // lldpLocPortId
		".1.0.8802.1.1.2.1.4.1.1.5",     // lldpRemChassisId
		".1.0.8802.1.1.2.1.4.1.1.6",     // lldpRemPortIdSubtype
		".1.0.8802.1.1.2.1.4.1.1.7",     // lldpRemPortId
		".1.0.8802.1.1.2.1.4.1.1.8",     // lldpRemPortDesc
		".1.0.8802.1.1.2.1.4.1.1.9",     // lldpRemSysName
		".1.0.8802.1.1.2.1.4.1.1.10",    // lldpRemSysDesc
		".1.0.8802.1.1.2.1.4.1.1.12",    // lldpRemSysCapEnabled
		".1.0.8802.1.1.2.1.4.2.1.3",     // lldpRemManAddrIfSubtype (the index carries the address)
		".1.3.6.1.4.1.9.9.23.1.2.1.1.4", // CISCO-CDP-MIB cdpCacheAddress
		".1.3.6.1.4.1.9.9.23.1.2.1.1.6", // cdpCacheDeviceId
		".1.3.6.1.4.1.9.9.23.1.2.1.1.7", // cdpCacheDevicePort
		".1.3.6.1.4.1.9.9.23.1.2.1.1.8", // cdpCachePlatform
		".1.3.6.1.4.1.9.9.23.1.2.1.1.9", // cdpCacheCapabilities
	}
	// Columns that are binary by definition: always sent as Hex-STRING so the server reads them as bytes.
	hexColumns = []string{
		".1.0.8802.1.1.2.1.4.1.1.5.",
		".1.0.8802.1.1.2.1.4.1.1.12.",
		".1.3.6.1.4.1.9.9.23.1.2.1.1.4.",
		".1.3.6.1.4.1.9.9.23.1.2.1.1.9.",
	}
)

// Var is one SNMP value, independent of the SNMP library (tests build them by hand).
type Var struct {
	OID   string
	Type  gosnmp.Asn1BER
	Value any
}

// Session reads one device.
type Session interface {
	Get(oids []string) ([]Var, error)
	Walk(root string) ([]Var, error)
	// WalkLimit walks root but stops after max rows (cut is then true), asking for rep rows per GETBULK.
	WalkLimit(root string, max, rep int) (vars []Var, cut bool, err error)
	Close()
}

// Dialer opens a session to host with one credential profile.
type Dialer func(host string, port int, cred Credential, timeout time.Duration, retries int) (Session, error)

type gosnmpSession struct{ g *gosnmp.GoSNMP }

func dialSNMP(host string, port int, cred Credential, timeout time.Duration, retries int) (Session, error) {
	g := &gosnmp.GoSNMP{
		Target:         host,
		Port:           uint16(port),
		Timeout:        timeout,
		Retries:        retries,
		MaxRepetitions: 20,
		MaxOids:        gosnmp.MaxOids,
	}
	switch cred.Version {
	case "2c":
		g.Version = gosnmp.Version2c
		g.Community = secretValue(cred.Community)
	case "3":
		g.Version = gosnmp.Version3
		g.SecurityModel = gosnmp.UserSecurityModel
		usm := &gosnmp.UsmSecurityParameters{UserName: cred.Username}
		auth, ok := authProtocols[strings.ToUpper(cred.AuthProtocol)]
		if !ok {
			return nil, fmt.Errorf("unknown auth_protocol %q", cred.AuthProtocol)
		}
		usm.AuthenticationProtocol = auth
		usm.AuthenticationPassphrase = secretValue(cred.AuthPassphrase)
		g.MsgFlags = gosnmp.AuthNoPriv
		if cred.PrivProtocol != "" {
			priv, ok := privProtocols[strings.ToUpper(cred.PrivProtocol)]
			if !ok {
				return nil, fmt.Errorf("unknown priv_protocol %q", cred.PrivProtocol)
			}
			usm.PrivacyProtocol = priv
			usm.PrivacyPassphrase = secretValue(cred.PrivPassphrase)
			g.MsgFlags = gosnmp.AuthPriv
		}
		g.SecurityParameters = usm
	default:
		return nil, errors.New("unsupported SNMP version")
	}
	if err := g.Connect(); err != nil {
		return nil, err
	}
	return &gosnmpSession{g: g}, nil
}

var authProtocols = map[string]gosnmp.SnmpV3AuthProtocol{
	"MD5": gosnmp.MD5, "SHA": gosnmp.SHA, "SHA224": gosnmp.SHA224, "SHA256": gosnmp.SHA256, "SHA384": gosnmp.SHA384, "SHA512": gosnmp.SHA512,
}

var privProtocols = map[string]gosnmp.SnmpV3PrivProtocol{
	"DES": gosnmp.DES, "AES": gosnmp.AES, "AES192": gosnmp.AES192, "AES256": gosnmp.AES256, "AES192C": gosnmp.AES192C, "AES256C": gosnmp.AES256C,
}

func toVars(pdus []gosnmp.SnmpPDU) []Var {
	out := make([]Var, 0, len(pdus))
	for _, p := range pdus {
		out = append(out, Var{OID: p.Name, Type: p.Type, Value: p.Value})
	}
	return out
}

func (s *gosnmpSession) Get(oids []string) ([]Var, error) {
	r, err := s.g.Get(oids)
	if err != nil {
		return nil, err
	}
	return toVars(r.Variables), nil
}

func (s *gosnmpSession) Walk(root string) ([]Var, error) {
	var (
		pdus []gosnmp.SnmpPDU
		err  error
	)
	if s.g.Version == gosnmp.Version1 {
		pdus, err = s.g.WalkAll(root)
	} else {
		pdus, err = s.g.BulkWalkAll(root)
	}
	return toVars(pdus), err
}

func (s *gosnmpSession) WalkLimit(root string, max, rep int) ([]Var, bool, error) {
	var out []Var
	cut := false
	fn := func(p gosnmp.SnmpPDU) error {
		if len(out) >= max {
			cut = true
			return errEnough
		}
		out = append(out, Var{OID: p.Name, Type: p.Type, Value: p.Value})
		return nil
	}
	var err error
	if s.g.Version == gosnmp.Version1 {
		err = s.g.Walk(root, fn)
	} else {
		old := s.g.MaxRepetitions
		s.g.MaxRepetitions = uint32(rep)
		err = s.g.BulkWalk(root, fn)
		s.g.MaxRepetitions = old
	}
	if errors.Is(err, errEnough) {
		err = nil
	}
	return out, cut, err
}

func (s *gosnmpSession) Close() {
	if s.g.Conn != nil {
		_ = s.g.Conn.Close()
	}
}

// formatVar writes one value the way `snmpwalk -On` does, which is what the server's reader expects:
//
//	.1.3.6.1.2.1.1.5.0 = STRING: "core-sw1"
//	.1.0.8802.1.1.2.1.4.1.1.5.0.49.1 = Hex-STRING: 00 11 22 33 44 55
//
// It returns "" for values that say "not there" (noSuchObject, endOfMibView, null).
func formatVar(v Var) string {
	oid := v.OID
	if !strings.HasPrefix(oid, ".") {
		oid = "." + oid
	}
	var val string
	switch v.Type {
	case gosnmp.OctetString:
		b, _ := v.Value.([]byte)
		if forceHex(oid) || !printable(b) {
			val = "Hex-STRING: " + hexBytes(b)
		} else {
			val = `STRING: "` + strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\t", " ").Replace(strings.TrimRight(string(b), "\x00")) + `"`
		}
	case gosnmp.Integer:
		val = fmt.Sprintf("INTEGER: %d", v.Value)
	case gosnmp.Gauge32, gosnmp.Uinteger32:
		val = fmt.Sprintf("Gauge32: %d", v.Value)
	case gosnmp.Counter32:
		val = fmt.Sprintf("Counter32: %d", v.Value)
	case gosnmp.TimeTicks:
		val = fmt.Sprintf("Timeticks: (%d)", v.Value)
	case gosnmp.ObjectIdentifier:
		val = fmt.Sprintf("OID: %s", v.Value)
	case gosnmp.IPAddress:
		val = fmt.Sprintf("IpAddress: %s", v.Value)
	default:
		return ""
	}
	return oid + " = " + val
}

func forceHex(oid string) bool {
	for _, p := range routingHexColumns {
		if strings.HasPrefix(oid, p) {
			return true
		}
	}
	for _, p := range hexColumns {
		if strings.HasPrefix(oid, p) {
			return true
		}
	}
	return false
}

func printable(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	for i, c := range b {
		if c == 0 && i == len(b)-1 {
			continue
		}
		if (c < 32 && c != '\t' && c != '\n' && c != '\r') || c > 126 {
			return false
		}
	}
	return true
}

func hexBytes(b []byte) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = fmt.Sprintf("%02X", c)
	}
	return strings.Join(parts, " ")
}
