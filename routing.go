package main

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Routing: who peers with whom (OSPF, BGP, EIGRP, IS-IS) and each router's installed routes, read
// over SNMP with GET / GETBULK only. The server reads these values with the same rules as pasted
// "show ip route" / "show ip ospf neighbor" output; the collector decides nothing about the drawing.
//
// Routing tables can be huge (a router with a full Internet BGP table has about a million routes),
// so the route table is read with hard limits:
//   - at most maxRouteRows rows of the route table are read per device;
//   - BGP routes are left out when there are more than maxBGPRoutes of them (or the read was cut),
//     except the default route; BGP sessions are always read from the peer tables;
//   - at most maxRoutesPerDevice routes are kept per device and maxReportRoutes for the whole report,
//     shared fairly between routers when there are more (own, connected, static and IGP routes first);
//   - whatever is left out is counted in the walk's routes_omitted, so the customer is told.
const (
	maxRouteRows        = 50_000
	maxBGPRoutes        = 5_000
	maxRoutesPerDevice  = 20_000
	maxReportRoutes     = 20_000
	routeWalkRepeat     = 50
	oidInetCidrProto    = ".1.3.6.1.2.1.4.24.7.1.9"
	oidInetCidrType     = ".1.3.6.1.2.1.4.24.7.1.8"
	oidInetCidrIfIndex  = ".1.3.6.1.2.1.4.24.7.1.7"
	oidIPCidrProto      = ".1.3.6.1.2.1.4.24.4.1.7"
	oidIPCidrType       = ".1.3.6.1.2.1.4.24.4.1.6"
	oidIPCidrIfIndex    = ".1.3.6.1.2.1.4.24.4.1.5"
	oidIPAdEntIfIndex   = ".1.3.6.1.2.1.4.20.1.2"
	oidOspfNbrRtrID     = ".1.3.6.1.2.1.14.10.1.3"
	oidBgpPeerState     = ".1.3.6.1.2.1.15.3.1.2"
	oidCbgpPeer2State   = ".1.3.6.1.4.1.9.9.187.1.2.5.1.3"
	oidAristaPeerRemote = ".1.3.6.1.4.1.30065.4.1.1.2.1.5"
	oidJnxPeerRemote    = ".1.3.6.1.4.1.2636.5.1.1.2.1.1.1.11"
	oidEigrpPeerAddr    = ".1.3.6.1.4.1.9.9.449.1.4.1.1.3"
	oidEigrpPeerIfIndex = ".1.3.6.1.4.1.9.9.449.1.4.1.1.4"
	oidIsisAdjAddr      = ".1.3.6.1.2.1.138.1.6.3.1.3"
	oidCiiAdjAddr       = ".1.3.6.1.4.1.9.10.118.1.6.3.1.3"
)

// Scalars read with one GET (missing ones answer noSuchObject and are skipped).
var routingScalars = []string{
	".1.3.6.1.2.1.14.1.1.0",           // OSPF-MIB ospfRouterId
	".1.3.6.1.2.1.14.1.4.0",           // ospfAreaBdrRtrStatus
	".1.3.6.1.2.1.14.1.5.0",           // ospfASBdrRtrStatus
	".1.3.6.1.2.1.15.2.0",             // BGP4-MIB bgpLocalAs (16-bit)
	".1.3.6.1.2.1.15.4.0",             // bgpIdentifier
	".1.3.6.1.4.1.9.9.187.1.3.2.0",    // CISCO-BGP4-MIB cbgpLocalAs (4-byte)
	".1.3.6.1.2.1.138.1.1.1.3.0",      // ISIS-MIB isisSysID
	".1.3.6.1.4.1.9.10.118.1.1.1.3.0", // CISCO-IETF-ISIS-MIB ciiSysID
}

// Small routing tables, walked whole (one row per interface, neighbor or peer).
var routingRoots = []string{
	".1.3.6.1.2.1.4.20.1.2",              // IP-MIB ipAdEntIfIndex (the index is the address)
	".1.3.6.1.2.1.4.20.1.3",              // ipAdEntNetMask
	".1.3.6.1.2.1.14.7.1.3",              // OSPF-MIB ospfIfAreaId
	".1.3.6.1.2.1.14.10.1.3",             // ospfNbrRtrId
	".1.3.6.1.2.1.14.10.1.6",             // ospfNbrState
	".1.3.6.1.2.1.15.3.1.2",              // BGP4-MIB bgpPeerState
	".1.3.6.1.2.1.15.3.1.5",              // bgpPeerLocalAddr
	".1.3.6.1.2.1.15.3.1.9",              // bgpPeerRemoteAs
	".1.3.6.1.4.1.9.9.187.1.2.5.1.3",     // CISCO-BGP4-MIB cbgpPeer2State
	".1.3.6.1.4.1.9.9.187.1.2.5.1.6",     // cbgpPeer2LocalAddr
	".1.3.6.1.4.1.9.9.187.1.2.5.1.8",     // cbgpPeer2LocalAs
	".1.3.6.1.4.1.9.9.187.1.2.5.1.11",    // cbgpPeer2RemoteAs (4-byte)
	".1.3.6.1.4.1.30065.4.1.1.2.1.3",     // ARISTA-BGP4V2-MIB aristaBgp4V2PeerLocalAddr
	".1.3.6.1.4.1.30065.4.1.1.2.1.5",     // aristaBgp4V2PeerRemoteAddr
	".1.3.6.1.4.1.30065.4.1.1.2.1.7",     // aristaBgp4V2PeerLocalAs
	".1.3.6.1.4.1.30065.4.1.1.2.1.10",    // aristaBgp4V2PeerRemoteAs
	".1.3.6.1.4.1.30065.4.1.1.2.1.13",    // aristaBgp4V2PeerState
	".1.3.6.1.4.1.2636.5.1.1.2.1.1.1.2",  // BGP4-V2-MIB-JUNIPER jnxBgpM2PeerState
	".1.3.6.1.4.1.2636.5.1.1.2.1.1.1.7",  // jnxBgpM2PeerLocalAddr
	".1.3.6.1.4.1.2636.5.1.1.2.1.1.1.9",  // jnxBgpM2PeerLocalAs
	".1.3.6.1.4.1.2636.5.1.1.2.1.1.1.11", // jnxBgpM2PeerRemoteAddr
	".1.3.6.1.4.1.2636.5.1.1.2.1.1.1.13", // jnxBgpM2PeerRemoteAs
	".1.3.6.1.4.1.9.9.449.1.4.1.1.3",     // CISCO-EIGRP-MIB cEigrpPeerAddr
	".1.3.6.1.4.1.9.9.449.1.4.1.1.4",     // cEigrpPeerIfIndex
	".1.3.6.1.2.1.138.1.6.1.1.2",         // ISIS-MIB isisISAdjState
	".1.3.6.1.2.1.138.1.6.1.1.6",         // isisISAdjNeighSysID
	".1.3.6.1.2.1.138.1.6.1.1.8",         // isisISAdjUsage
	".1.3.6.1.2.1.138.1.6.3.1.3",         // isisISAdjIPAddrAddress
	".1.3.6.1.4.1.9.10.118.1.6.1.1.2",    // CISCO-IETF-ISIS-MIB (same columns)
	".1.3.6.1.4.1.9.10.118.1.6.1.1.6",
	".1.3.6.1.4.1.9.10.118.1.6.1.1.8",
	".1.3.6.1.4.1.9.10.118.1.6.3.1.3",
}

// Addresses and system IDs: always sent as Hex-STRING, so "ABCD" (65.66.67.68) is never read as text.
var routingHexColumns = []string{
	".1.3.6.1.4.1.9.9.187.1.2.5.1.6.",
	".1.3.6.1.4.1.30065.4.1.1.2.1.3.",
	".1.3.6.1.4.1.30065.4.1.1.2.1.5.",
	".1.3.6.1.4.1.2636.5.1.1.2.1.1.1.7.",
	".1.3.6.1.4.1.2636.5.1.1.2.1.1.1.11.",
	".1.3.6.1.4.1.9.9.449.1.4.1.1.3.",
	".1.3.6.1.2.1.138.1.1.1.3.",
	".1.3.6.1.2.1.138.1.6.1.1.6.",
	".1.3.6.1.2.1.138.1.6.3.1.3.",
	".1.3.6.1.4.1.9.10.118.1.1.1.3.",
	".1.3.6.1.4.1.9.10.118.1.6.1.1.6.",
	".1.3.6.1.4.1.9.10.118.1.6.3.1.3.",
}

// IANAipRouteProtocol values.
const (
	protoLocal = 2
	protoBGP   = 14
)

// route is one row of the route table the collector may send.
type route struct {
	index string // table index after the column (dest, prefix length, policy, next hop)
	proto int
	rank  int  // 0 own/connected, 1 static, 2 IGP, 3 the rest: what is kept first when cutting
	dflt  bool // 0.0.0.0/0
	lines []string
}

// routeTable is one device's routes, kept apart from the walk text until the report-wide budget is applied.
type routeTable struct {
	routes  []route
	omitted int
}

var errEnough = errors.New("row limit reached")

// readRoutes reads the route table: inetCidrRouteTable, or ipCidrRouteTable on older devices.
// It returns the routes to send, the ifIndexes they name, and a non-nil partial error when the read
// stopped part way.
func readRoutes(s Session) (*routeTable, map[string]bool, error) {
	protoCol, typeCol, ifCol := oidInetCidrProto, oidInetCidrType, oidInetCidrIfIndex
	protos, cut, err := s.WalkLimit(protoCol, maxRouteRows, routeWalkRepeat)
	if err == nil && len(protos) == 0 {
		protoCol, typeCol, ifCol = oidIPCidrProto, oidIPCidrType, oidIPCidrIfIndex
		protos, cut, err = s.WalkLimit(protoCol, maxRouteRows, routeWalkRepeat)
	}
	t := &routeTable{}
	if len(protos) == 0 {
		return t, nil, err
	}
	var partial error
	if err != nil {
		partial = fmt.Errorf("route table: %v", err)
	}
	all := make([]route, 0, len(protos))
	bgp := 0
	for _, v := range protos {
		idx := strings.TrimPrefix(dotted0(v.OID), protoCol+".")
		if _, ok := skipInet(strings.Split(idx, "."), 0); protoCol == oidInetCidrProto && !ok {
			continue // IPv6 (Nuvochart draws IPv4 routing for now)
		}
		p := intValue(v.Value)
		r := route{index: idx, proto: p, rank: routeRank(p), dflt: isDefaultRoute(protoCol, idx)}
		if line := formatVar(v); line != "" {
			r.lines = append(r.lines, line)
		}
		if p == protoBGP {
			bgp++
		}
		all = append(all, r)
	}
	// A big BGP table can't be kept on a shape anyway, and a part of one would send Path check the
	// wrong way: leave BGP routes out (except the default) when there are many or the read was cut.
	dropBGP := bgp > maxBGPRoutes || cut || err != nil
	byIndex := map[string]int{}
	for _, r := range all {
		if r.proto == protoBGP && dropBGP && !r.dflt {
			t.omitted++
			continue
		}
		byIndex[r.index] = len(t.routes)
		t.routes = append(t.routes, r)
	}
	if cut {
		t.omitted++ // at least one more row exists; the server says "left out" either way
	}
	t.trim(maxRoutesPerDevice)
	byIndex = map[string]int{}
	for i, r := range t.routes {
		byIndex[r.index] = i
	}
	// Reject / blackhole routes (type 2 or 5) and the interface of routes without a next hop.
	ifs := map[string]bool{}
	if partial == nil {
		types, _, err := s.WalkLimit(typeCol, maxRouteRows, routeWalkRepeat)
		for _, v := range types {
			i, ok := byIndex[strings.TrimPrefix(dotted0(v.OID), typeCol+".")]
			if n := intValue(v.Value); ok && (n == 2 || n == 5) {
				t.routes[i].lines = append(t.routes[i].lines, formatVar(v))
			}
		}
		if err != nil {
			partial = fmt.Errorf("route table: %v", err)
		}
	}
	if partial == nil {
		ifIdx, _, err := s.WalkLimit(ifCol, maxRouteRows, routeWalkRepeat)
		for _, v := range ifIdx {
			idx := strings.TrimPrefix(dotted0(v.OID), ifCol+".")
			i, ok := byIndex[idx]
			n := intValue(v.Value)
			if !ok || n <= 0 || (hasNextHop(protoCol, idx) && t.routes[i].proto != protoLocal) {
				continue
			}
			t.routes[i].lines = append(t.routes[i].lines, formatVar(v))
			ifs[strconv.Itoa(n)] = true
		}
		if err != nil {
			partial = fmt.Errorf("route table: %v", err)
		}
	}
	return t, ifs, partial
}

// trim keeps at most n routes: own and connected first, then static, IGP, then the rest, each in table order.
func (t *routeTable) trim(n int) {
	if len(t.routes) <= n {
		return
	}
	order := make([]int, len(t.routes))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return t.routes[order[a]].rank < t.routes[order[b]].rank })
	keep := map[int]bool{}
	for _, i := range order[:n] {
		keep[i] = true
	}
	out := t.routes[:0:0]
	for i, r := range t.routes {
		if keep[i] {
			out = append(out, r)
		}
	}
	t.omitted += len(t.routes) - len(out)
	t.routes = out
}

func (t *routeTable) text() string {
	var b strings.Builder
	for _, r := range t.routes {
		for _, l := range r.lines {
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func routeRank(proto int) int {
	switch proto {
	case protoLocal:
		return 0
	case 3: // netmgmt = static
		return 1
	case 8, 9, 13, 16: // rip, isIs, ospf, ciscoEigrp
		return 2
	default:
		return 3
	}
}

// isDefaultRoute: inetCidrRouteTable index "1.4.0.0.0.0.0…" (or without the length), ipCidrRouteTable "0.0.0.0.0.0.0.0…".
func isDefaultRoute(col, idx string) bool {
	p := strings.Split(idx, ".")
	if col == oidIPCidrProto {
		return len(p) >= 8 && strings.Join(p[:8], ".") == "0.0.0.0.0.0.0.0"
	}
	i, ok := skipInet(p, 0)
	return ok && i < len(p) && strings.Join(p[i-4:i+1], ".") == "0.0.0.0.0"
}

// hasNextHop: the row's next hop is a real address (not missing, not 0.0.0.0).
func hasNextHop(col, idx string) bool {
	nh := nextHop(col, idx)
	return nh != "" && nh != "0.0.0.0"
}

// nextHop reads the next hop out of a route table index.
//
//	ipCidrRouteTable:   dest(4).mask(4).tos.nextHop(4)
//	inetCidrRouteTable: destType.len.dest.pfxLen.policy(len.sub…).nextHopType.len.nextHop (some devices omit the lengths)
func nextHop(col, idx string) string {
	p := strings.Split(idx, ".")
	if col == oidIPCidrProto {
		if len(p) < 13 {
			return ""
		}
		return dotted(p[9:13])
	}
	i, ok := skipInet(p, 0)
	if !ok || i+2 > len(p) {
		return ""
	}
	i++ // prefix length
	pol, err := strconv.Atoi(p[i])
	if err != nil {
		return ""
	}
	i += 1 + pol
	if i >= len(p) || p[i] != "1" {
		return "" // unknown(0) / IPv6: no IPv4 next hop
	}
	j, ok := skipInet(p, i)
	if !ok {
		return ""
	}
	return dotted(p[j-4 : j])
}

// skipInet steps over an IPv4 InetAddressType.InetAddress at p[i:], with or without its length part.
func skipInet(p []string, i int) (int, bool) {
	if i >= len(p) || p[i] != "1" {
		return 0, false
	}
	if i+6 <= len(p) && p[i+1] == "4" && dotted(p[i+2:i+6]) != "" {
		return i + 6, true
	}
	if i+5 <= len(p) && dotted(p[i+1:i+5]) != "" {
		return i + 5, true
	}
	return 0, false
}

func intValue(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case uint:
		return int(n)
	case uint32:
		return int(n)
	case uint64:
		return int(n)
	}
	return 0
}

// shareRoutes applies the report-wide route budget: small tables stay whole, the rest share what is
// left evenly. It returns how many routes each device may keep.
func shareRoutes(sizes []int, budget int) []int {
	out := make([]int, len(sizes))
	order := make([]int, len(sizes))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return sizes[order[a]] < sizes[order[b]] })
	left := budget
	for k, i := range order {
		take := min(sizes[i], left/(len(order)-k))
		out[i] = take
		left -= take
	}
	return out
}

// routingNeighborAddrs: addresses of OSPF neighbors, BGP peers, EIGRP neighbors and IS-IS adjacencies,
// so routers that are not LLDP / CDP neighbors (WAN links, multihop BGP) are read too, inside allow only.
func routingNeighborAddrs(vars []Var) []string {
	var out []string
	add := func(b []byte) {
		if len(b) == 4 {
			out = append(out, fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3]))
		}
	}
	for _, v := range vars {
		oid := dotted0(v.OID)
		switch {
		case strings.HasPrefix(oid, oidOspfNbrRtrID+"."):
			// An OSPF neighbor's router ID is usually its loopback: the address it is managed on.
			if ip, ok := v.Value.(string); ok && ip != "0.0.0.0" {
				out = append(out, ip)
			}
		case strings.HasPrefix(oid, oidBgpPeerState+"."):
			// bgpPeerTable index: the peer address. (OSPF neighbors are followed by router ID above:
			// their interface address is the same router again, often not reachable for SNMP.)
			idx := strings.Split(strings.TrimPrefix(oid, oidBgpPeerState+"."), ".")
			if len(idx) >= 4 {
				if ip := dotted(idx[:4]); ip != "" {
					out = append(out, ip)
				}
			}
		case strings.HasPrefix(oid, oidCbgpPeer2State+"."):
			idx := strings.Split(strings.TrimPrefix(oid, oidCbgpPeer2State+"."), ".")
			if len(idx) >= 6 && idx[0] == "1" && idx[1] == "4" {
				if ip := dotted(idx[2:6]); ip != "" {
					out = append(out, ip)
				}
			}
		case strings.HasPrefix(oid, oidAristaPeerRemote+"."), strings.HasPrefix(oid, oidJnxPeerRemote+"."),
			strings.HasPrefix(oid, oidEigrpPeerAddr+"."), strings.HasPrefix(oid, oidIsisAdjAddr+"."), strings.HasPrefix(oid, oidCiiAdjAddr+"."):
			if b, ok := v.Value.([]byte); ok {
				add(b)
			}
		}
	}
	return out
}

// routingIfIndexes: interfaces that routing names (own addresses, EIGRP neighbors), so their ifName rows are kept.
func routingIfIndexes(vars []Var) map[string]bool {
	out := map[string]bool{}
	for _, v := range vars {
		oid := dotted0(v.OID)
		if strings.HasPrefix(oid, oidIPAdEntIfIndex+".") || strings.HasPrefix(oid, oidEigrpPeerIfIndex+".") {
			if n := intValue(v.Value); n > 0 {
				out[strconv.Itoa(n)] = true
			}
		}
	}
	return out
}

// ownAddrs: the device's own IPv4 addresses (ipAddrTable index), so the crawl doesn't read the same
// router again by another of its addresses.
func ownAddrs(vars []Var) []string {
	var out []string
	for _, v := range vars {
		oid := dotted0(v.OID)
		if strings.HasPrefix(oid, oidIPAdEntIfIndex+".") {
			if ip := dotted(strings.Split(oid[len(oidIPAdEntIfIndex)+1:], ".")); ip != "" {
				out = append(out, ip)
			}
		}
	}
	return out
}
