package main

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
)

func gauge(oid string, n uint) Var { return Var{OID: oid, Type: gosnmp.Gauge32, Value: n} }
func ipv(oid, ip string) Var       { return Var{OID: oid, Type: gosnmp.IPAddress, Value: ip} }

// inetRoute: the inetCidrRouteTable columns of one route (proto, type, ifIndex).
func inetRoute(dest string, plen int, nh string, proto, typ, ifIdx int) []Var {
	nhPart := "0.0"
	if nh != "" {
		nhPart = "1.4." + nh
	}
	idx := fmt.Sprintf("1.4.%s.%d.2.0.0.%s", dest, plen, nhPart)
	return []Var{
		num(oidInetCidrProto+"."+idx, proto),
		num(oidInetCidrType+"."+idx, typ),
		num(oidInetCidrIfIndex+"."+idx, ifIdx),
	}
}

// columns puts the rows of each column together, in walk order, like a device answers.
func columns(rows ...[]Var) []Var {
	var proto, typ, ifs []Var
	for _, r := range rows {
		proto = append(proto, r[0])
		typ = append(typ, r[1])
		ifs = append(ifs, r[2])
	}
	return append(append(proto, typ...), ifs...)
}

func lines(t *routeTable) string { return t.text() }

func TestReadRoutesKeepsIGPAndDropsBigBGP(t *testing.T) {
	rows := [][]Var{
		inetRoute("10.0.12.0", 30, "", 2, 3, 1),            // connected
		inetRoute("10.255.0.2", 32, "10.0.12.2", 13, 4, 1), // OSPF
		inetRoute("0.0.0.0", 0, "203.0.113.1", 14, 4, 3),   // BGP default: kept
		inetRoute("192.168.50.0", 24, "", 3, 5, 10),        // static blackhole
	}
	for i := 0; i < maxBGPRoutes+1; i++ {
		rows = append(rows, inetRoute(fmt.Sprintf("%d.%d.0.0", 11+i/256, i%256), 16, "10.255.0.1", 14, 4, 0))
	}
	s := fakeSession{vars: columns(rows...), closed: new(bool)}
	tbl, ifs, partial := readRoutes(s)
	if partial != nil {
		t.Fatal(partial)
	}
	if len(tbl.routes) != 4 || tbl.omitted != maxBGPRoutes+1 {
		t.Fatalf("kept %d, omitted %d", len(tbl.routes), tbl.omitted)
	}
	text := lines(tbl)
	for _, want := range []string{
		".1.3.6.1.2.1.4.24.7.1.9.1.4.0.0.0.0.0.2.0.0.1.4.203.0.113.1 = INTEGER: 14",
		".1.3.6.1.2.1.4.24.7.1.8.1.4.192.168.50.0.24.2.0.0.0.0 = INTEGER: 5", // blackhole type sent
		".1.3.6.1.2.1.4.24.7.1.7.1.4.10.0.12.0.30.2.0.0.0.0 = INTEGER: 1",    // connected: its interface
	} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	// A route with a next hop doesn't need its interface; a "remote" type isn't sent.
	if strings.Contains(text, ".1.3.6.1.2.1.4.24.7.1.7.1.4.10.255.0.2.") || strings.Contains(text, "= INTEGER: 4\n") {
		t.Errorf("sent more than needed:\n%s", text)
	}
	if !ifs["1"] || !ifs["10"] || ifs["3"] {
		t.Errorf("interfaces named by routes: %v", ifs)
	}
}

func TestReadRoutesSmallBGPTableIsKept(t *testing.T) {
	s := fakeSession{vars: columns(
		inetRoute("10.0.12.0", 30, "", 2, 3, 1),
		inetRoute("172.16.0.0", 16, "10.255.0.2", 14, 4, 0),
	), closed: new(bool)}
	tbl, _, _ := readRoutes(s)
	if len(tbl.routes) != 2 || tbl.omitted != 0 {
		t.Fatalf("kept %d, omitted %d", len(tbl.routes), tbl.omitted)
	}
}

func TestReadRoutesCutTableAndPerDeviceCap(t *testing.T) {
	var rows [][]Var
	for i := 0; i < maxRouteRows+10; i++ {
		rows = append(rows, inetRoute(fmt.Sprintf("10.%d.%d.0", 100+i/65536, (i/256)%256), 24, "10.0.0.1", 13, 4, 1))
	}
	rows = append(rows, inetRoute("0.0.0.0", 0, "10.0.0.9", 14, 4, 1))
	s := fakeSession{vars: columns(rows...), closed: new(bool)}
	tbl, _, _ := readRoutes(s)
	if len(tbl.routes) != maxRoutesPerDevice {
		t.Fatalf("kept %d routes, want %d", len(tbl.routes), maxRoutesPerDevice)
	}
	// 30,000 past the per-device cap, and at least one more that was never read.
	if tbl.omitted != maxRouteRows-maxRoutesPerDevice+1 {
		t.Fatalf("omitted %d", tbl.omitted)
	}
}

func TestReadRoutesOldTable(t *testing.T) {
	// ipCidrRouteTable: dest.mask.tos.nextHop
	idx := "0.0.0.0.0.0.0.0.0.10.0.45.1"
	s := fakeSession{vars: []Var{
		num(oidIPCidrProto+"."+idx, 3),
		num(oidIPCidrType+"."+idx, 4),
		num(oidIPCidrIfIndex+"."+idx, 1),
	}, closed: new(bool)}
	tbl, _, _ := readRoutes(s)
	if len(tbl.routes) != 1 || !tbl.routes[0].dflt || !strings.Contains(lines(tbl), ".1.3.6.1.2.1.4.24.4.1.7."+idx+" = INTEGER: 3") {
		t.Fatalf("%+v", tbl.routes)
	}
}

func TestNextHop(t *testing.T) {
	cases := map[string]string{
		"1.4.10.1.0.0.24.2.0.0.1.4.10.0.0.2": "10.0.0.2",
		"1.4.10.1.0.0.24.2.0.0.0.0":          "",
		"1.10.1.0.0.24.2.0.0.1.10.0.0.2":     "10.0.0.2", // without the length parts
		"2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.0.64.2.0.0.2.16.254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1": "",
	}
	for idx, want := range cases {
		if got := nextHop(oidInetCidrProto, idx); got != want {
			t.Errorf("%s: %q, want %q", idx, got, want)
		}
	}
	if got := nextHop(oidIPCidrProto, "10.1.0.0.255.255.0.0.0.10.0.0.2"); got != "10.0.0.2" {
		t.Errorf("ipCidr: %q", got)
	}
}

func TestShareRoutes(t *testing.T) {
	got := shareRoutes([]int{22000, 10, 300, 15000}, 20000)
	sum := 0
	for _, n := range got {
		sum += n
	}
	if got[1] != 10 || got[2] != 300 || sum != 20000 || got[0] != got[3] {
		t.Fatalf("%v (sum %d)", got, sum)
	}
}

// Routers that are only routing neighbors (no LLDP between them) are read too, inside allow, and a
// router is read once even though its neighbors know it by several addresses.
func TestCrawlFollowsRoutingNeighbors(t *testing.T) {
	devices["10.0.0.1"] = append(devices["10.0.0.1"],
		ipv(".1.3.6.1.2.1.14.10.1.3.10.9.9.2.0", "10.0.0.50"), // OSPF neighbor 10.9.9.2, router ID 10.0.0.50
		num(".1.3.6.1.2.1.14.10.1.6.10.9.9.2.0", 8),
		num(".1.3.6.1.2.1.15.3.1.2.198.51.100.9", 6), // eBGP peer outside allow: not read
	)
	devices["10.0.0.50"] = []Var{
		str(".1.3.6.1.2.1.1.5.0", "wan-r1"),
		num(".1.3.6.1.2.1.4.20.1.2.10.9.9.2", 1),
		num(".1.3.6.1.2.1.4.20.1.2.10.0.0.50", 2),
		raw(".1.3.6.1.4.1.9.9.449.1.4.1.1.3.0.100.0", 10, 9, 9, 1), // EIGRP back to the core's interface
	}
	defer func() {
		devices["10.0.0.1"] = devices["10.0.0.1"][:len(devices["10.0.0.1"])-3]
		delete(devices, "10.0.0.50")
	}()
	net := &fakeNet{good: "right-pass"}
	r := crawl(context.Background(), testConfig("10.0.0.0/16", "10.9.0.0/16"), net.dial, quiet)
	got := strings.Join(hosts(r), ",")
	if got != "10.0.0.1,10.0.0.11,10.0.0.50" {
		t.Fatalf("read %s", got)
	}
	for _, d := range net.dialed {
		if strings.HasPrefix(d, "198.51.100.9/") || strings.HasPrefix(d, "10.9.9.2/") {
			t.Errorf("read %s", d)
		}
	}
}

func TestFinishRoutesSharesTheReportBudget(t *testing.T) {
	c := &crawler{routes: map[string]*routeTable{}}
	mk := func(n int) *routeTable {
		t := &routeTable{}
		for i := range n {
			t.routes = append(t.routes, route{rank: 2, lines: []string{fmt.Sprintf(".1.3.6.1.2.1.4.24.7.1.9.%d = INTEGER: 13", i)}})
		}
		return t
	}
	c.report.Walks = []Walk{{Host: "a", Text: "x\n"}, {Host: "b", Text: "y\n"}}
	c.routes["a"] = mk(maxReportRoutes)
	c.routes["b"] = mk(100)
	c.finishRoutes()
	a, b := c.report.Walks[0], c.report.Walks[1]
	if got := strings.Count(b.Text, "\n"); got != 101 || b.RoutesOmitted != 0 {
		t.Fatalf("b: %d lines, %d omitted", got, b.RoutesOmitted)
	}
	if got := strings.Count(a.Text, "\n"); got != maxReportRoutes-100+1 || a.RoutesOmitted != 100 {
		t.Fatalf("a: %d lines, %d omitted", got, a.RoutesOmitted)
	}
}

func TestRoutingAddressesAreHex(t *testing.T) {
	// 65.66.67.68 is "ABCD" as text: an address column is sent as bytes.
	got := formatVar(raw(".1.3.6.1.4.1.9.9.449.1.4.1.1.3.0.100.0", 65, 66, 67, 68))
	if got != ".1.3.6.1.4.1.9.9.449.1.4.1.1.3.0.100.0 = Hex-STRING: 41 42 43 44" {
		t.Fatal(got)
	}
	if got := formatVar(gauge(".1.3.6.1.4.1.9.9.187.1.2.5.1.11.1.4.10.255.0.2", 4200000001)); got != ".1.3.6.1.4.1.9.9.187.1.2.5.1.11.1.4.10.255.0.2 = Gauge32: 4200000001" {
		t.Fatal(got)
	}
}
