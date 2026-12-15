package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"
)

// Report is what the collector sends (or writes with --dry-run). The server reads it with the same
// reader as a pasted snmpwalk, so it holds the raw walk text and nothing the collector inferred.
type Report struct {
	Collector struct {
		Version  string `json:"version"`
		Hostname string `json:"hostname"`
	} `json:"collector"`
	Walks  []Walk      `json:"walks"`
	Errors []HostError `json:"errors,omitempty"`
}

type Walk struct {
	Host string `json:"host"`
	Text string `json:"text"`
	// RoutesOmitted counts routes of this device left out of Text (BGP routes of a big table, or
	// past the route limits), so Nuvochart can tell the customer its routing table is not complete.
	RoutesOmitted int `json:"routesOmitted,omitempty"`
}

type HostError struct {
	Host    string `json:"host"`
	Message string `json:"message"`
}

const (
	// A switch's neighbors are a few kB; a router with 20,000 routes is about 1.6 MB.
	maxWalkBytes   = 3_000_000
	maxReportBytes = 7_000_000
)

type crawler struct {
	cfg  *Config
	dial Dialer
	log  func(format string, args ...any)

	mu      sync.Mutex
	seen    map[string]bool
	working map[string]int // host -> index of the credential that worked
	report  Report
	size    int
	routes  map[string]*routeTable // host -> routes not yet in its walk text (see finishRoutes)
	owned   map[string]bool        // addresses of devices already read (their other interfaces)
}

// crawl reads the seeds, then follows LLDP/CDP neighbor management addresses that are inside the
// allowed ranges, breadth first, until there is nothing new or max_devices is reached.
func crawl(ctx context.Context, cfg *Config, dial Dialer, logf func(string, ...any)) *Report {
	c := &crawler{cfg: cfg, dial: dial, log: logf, seen: map[string]bool{}, working: map[string]int{}, routes: map[string]*routeTable{}, owned: map[string]bool{}}
	// Always a list, never null: a report where no device answered must still say so to the server.
	c.report.Walks = []Walk{}
	queue := make(chan string, cfg.MaxDevices+len(cfg.Seeds))
	var pending sync.WaitGroup
	enqueue := func(host string) bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.seen[host] || c.owned[host] || len(c.seen) >= cfg.MaxDevices {
			return false
		}
		c.seen[host] = true
		pending.Add(1)
		queue <- host
		return true
	}
	for _, s := range cfg.Seeds {
		s = strings.TrimSpace(s)
		if a, err := netip.ParseAddr(s); err == nil && cfg.excluded(a) {
			c.log("seed %s is in an excluded range, skipped", s)
			continue
		}
		if s != "" {
			enqueue(s)
		}
	}
	var workers sync.WaitGroup
	for range cfg.Concurrency {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for host := range queue {
				if ctx.Err() == nil {
					for _, n := range c.read(host) {
						if a, err := netip.ParseAddr(n); err == nil && cfg.mayFollow(a) {
							enqueue(n)
						}
					}
				}
				pending.Done()
			}
		}()
	}
	pending.Wait()
	close(queue)
	workers.Wait()
	c.finishRoutes()
	// An address that didn't answer but belongs to a device that was read by another address (a
	// router's interface, found as a routing neighbor) is not a device that failed: drop it.
	errs := c.report.Errors[:0]
	for _, e := range c.report.Errors {
		if !c.owned[e.Host] {
			errs = append(errs, e)
		}
	}
	c.report.Errors = errs
	sort.Slice(c.report.Walks, func(i, j int) bool { return c.report.Walks[i].Host < c.report.Walks[j].Host })
	sort.Slice(c.report.Errors, func(i, j int) bool { return c.report.Errors[i].Host < c.report.Errors[j].Host })
	if len(c.seen) >= cfg.MaxDevices {
		c.log("stopped at max_devices (%d); raise it or narrow allow to read more", cfg.MaxDevices)
	}
	return &c.report
}

// read walks one device and returns the management addresses of its neighbors.
func (c *crawler) read(host string) []string {
	start := time.Now()
	vars, routes, routeIfs, partial, err := c.walkDevice(host)
	if err != nil {
		c.fail(host, err)
		return nil
	}
	if partial != nil {
		// Part of the device was read: send that, and say what is missing, so its links are not
		// silently dropped from the diagram (they would show as "gone" on the next report).
		c.fail(host, fmt.Errorf("read only in part: %v", partial))
	}
	for k := range routingIfIndexes(vars) {
		routeIfs[k] = true
	}
	vars = trimInterfaces(vars, routeIfs)
	var b strings.Builder
	for _, v := range vars {
		if line := formatVar(v); line != "" {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	text := b.String()
	if len(text) > maxWalkBytes {
		c.fail(host, fmt.Errorf("walk is larger than %d bytes", maxWalkBytes))
		return nil
	}
	// The route table may make the walk too big: keep what fits (own and IGP routes first).
	for routes != nil && len(routes.routes) > 0 && len(text)+len(routes.text()) > maxWalkBytes {
		routes.trim(len(routes.routes) * 3 / 4)
	}
	c.mu.Lock()
	if c.size+len(text) > maxReportBytes {
		c.mu.Unlock()
		c.fail(host, fmt.Errorf("report size limit reached"))
		return nil
	}
	c.size += len(text)
	c.report.Walks = append(c.report.Walks, Walk{Host: host, Text: text})
	if routes != nil && (len(routes.routes) > 0 || routes.omitted > 0) {
		c.routes[host] = routes
	}
	for _, ip := range ownAddrs(vars) {
		c.owned[ip] = true
	}
	c.mu.Unlock()
	neighbors := append(neighborAddrs(vars), routingNeighborAddrs(vars)...)
	nRoutes := 0
	if routes != nil {
		nRoutes = len(routes.routes)
	}
	c.log("%s: %d values, %d routes, %d neighbor addresses (%s)", host, len(vars), nRoutes, len(neighbors), time.Since(start).Round(time.Millisecond))
	return neighbors
}

func (c *crawler) fail(host string, err error) {
	msg := err.Error()
	if len(msg) > 160 {
		msg = msg[:160]
	}
	c.log("%s: %s", host, msg)
	c.mu.Lock()
	c.report.Errors = append(c.report.Errors, HostError{Host: host, Message: msg})
	c.mu.Unlock()
}

// walkDevice tries each credential profile until one answers sysName, then walks the fixed roots,
// then the routing MIBs. partial is set when the device stopped answering part way: vars (and
// routes) then hold what was read.
func (c *crawler) walkDevice(host string) (vars []Var, routes *routeTable, routeIfs map[string]bool, partial error, err error) {
	timeout := time.Duration(c.cfg.TimeoutSecs) * time.Second
	var lastErr error
	for i, cred := range c.cfg.Credentials {
		s, err := c.dial(host, c.cfg.Port, cred, timeout, c.cfg.Retries)
		if err != nil {
			lastErr = err
			continue
		}
		head, err := s.Get([]string{oidSysDescr, oidSysName})
		if err != nil || len(head) == 0 || head[len(head)-1].Type != gosnmp.OctetString {
			s.Close()
			if err == nil {
				err = fmt.Errorf("no sysName")
			}
			lastErr = fmt.Errorf("credential %q: %v", cred.Name, err)
			continue
		}
		vars = append([]Var{}, head...)
		routeIfs = map[string]bool{}
		for _, root := range walkRoots {
			// A device without CDP (or without LLDP) answers with nothing, not an error. An error is a
			// timeout or a refusal: keep what was read, stop asking (the rest would time out too).
			got, err := s.Walk(root)
			vars = append(vars, got...)
			if err != nil {
				partial = fmt.Errorf("%s: %v", rootName(root), err)
				break
			}
		}
		// Routing: a switch without OSPF or BGP answers each of these with nothing, in one request.
		if partial == nil {
			if got, err := s.Get(routingScalars); err == nil {
				vars = append(vars, got...)
			}
			for _, root := range routingRoots {
				got, err := s.Walk(root)
				vars = append(vars, got...)
				if err != nil {
					partial = fmt.Errorf("%s: %v", rootName(root), err)
					break
				}
			}
		}
		if partial == nil {
			var ifs map[string]bool
			routes, ifs, partial = readRoutes(s)
			for k := range ifs {
				routeIfs[k] = true
			}
		}
		s.Close()
		c.mu.Lock()
		c.working[host] = i
		c.mu.Unlock()
		return vars, routes, routeIfs, partial, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no credentials")
	}
	return nil, nil, nil, nil, lastErr
}

// finishRoutes adds each device's routes to its walk text once every device has been read, so the
// report-wide route budget is shared fairly instead of going to whichever router answered first.
func (c *crawler) finishRoutes() {
	idx := map[string]int{}
	var hosts []string
	var sizes []int
	for i, w := range c.report.Walks {
		if t := c.routes[w.Host]; t != nil {
			idx[w.Host] = i
			hosts = append(hosts, w.Host)
			sizes = append(sizes, len(t.routes))
		}
	}
	budget := maxReportRoutes
	for {
		shares := shareRoutes(sizes, budget)
		total := c.size
		for k, h := range hosts {
			t := *c.routes[h]
			t.trim(shares[k])
			total += len(t.text())
		}
		if total <= maxReportBytes || budget == 0 {
			for k, h := range hosts {
				t := c.routes[h]
				t.trim(shares[k])
				w := &c.report.Walks[idx[h]]
				w.Text += t.text()
				w.RoutesOmitted = t.omitted
			}
			return
		}
		budget = budget * 3 / 4
	}
}

// Interface tables whose rows are sent only for ports that have a neighbor: a stacked switch can
// have thousands of interfaces, and sending all of them filled the report long before max_devices.
var (
	oidIfName        = ".1.3.6.1.2.1.31.1.1.1.1."
	oidIfDescr       = ".1.3.6.1.2.1.2.2.1.2."
	oidLldpLocPortID = ".1.0.8802.1.1.2.1.3.7.1.3."
	oidLldpRem       = ".1.0.8802.1.1.2.1.4.1.1."
	oidLldpRemMan    = ".1.0.8802.1.1.2.1.4.2.1."
	oidCdpCache      = ".1.3.6.1.4.1.9.9.23.1.2.1.1."
)

// trimInterfaces drops ifName, ifDescr and lldpLocPortId rows of ports no LLDP or CDP neighbor is on
// and no routing names (keep). Nuvochart reads those tables only to name the local end of a link or route.
func trimInterfaces(vars []Var, keep map[string]bool) []Var {
	used := map[string]bool{}
	for k := range keep {
		used[k] = true
	}
	for _, v := range vars {
		oid := dotted0(v.OID)
		switch {
		case strings.HasPrefix(oid, oidLldpRem), strings.HasPrefix(oid, oidLldpRemMan):
			// column.timeMark.localPort.remIndex[...]
			p := strings.Split(oid[len(oidLldpRem):], ".")
			if len(p) >= 3 {
				used[p[2]] = true
			}
		case strings.HasPrefix(oid, oidCdpCache):
			// column.ifIndex.deviceIndex
			p := strings.Split(oid[len(oidCdpCache):], ".")
			if len(p) >= 2 {
				used[p[1]] = true
			}
		}
	}
	out := vars[:0:0]
	for _, v := range vars {
		oid := dotted0(v.OID)
		if idx, ok := portIndex(oid); ok && !used[idx] {
			continue
		}
		out = append(out, v)
	}
	return out
}

func portIndex(oid string) (string, bool) {
	for _, p := range []string{oidIfName, oidIfDescr, oidLldpLocPortID} {
		if strings.HasPrefix(oid, p) {
			return oid[len(p):], true
		}
	}
	return "", false
}

func dotted0(oid string) string {
	if strings.HasPrefix(oid, ".") {
		return oid
	}
	return "." + oid
}

func rootName(root string) string {
	switch {
	case strings.HasPrefix(root, ".1.0.8802."):
		return "LLDP-MIB"
	case strings.HasPrefix(root, ".1.3.6.1.4.1.9.9.23."):
		return "CISCO-CDP-MIB"
	case strings.HasPrefix(root, ".1.3.6.1.2.1.4."):
		return "IP-MIB"
	case strings.HasPrefix(root, ".1.3.6.1.2.1.14."):
		return "OSPF-MIB"
	case strings.HasPrefix(root, ".1.3.6.1.2.1.15."), strings.HasPrefix(root, ".1.3.6.1.4.1.9.9.187."), strings.HasPrefix(root, ".1.3.6.1.4.1.30065."), strings.HasPrefix(root, ".1.3.6.1.4.1.2636."):
		return "BGP MIB"
	case strings.HasPrefix(root, ".1.3.6.1.4.1.9.9.449."):
		return "CISCO-EIGRP-MIB"
	case strings.HasPrefix(root, ".1.3.6.1.2.1.138."), strings.HasPrefix(root, ".1.3.6.1.4.1.9.10.118."):
		return "ISIS-MIB"
	default:
		return "IF-MIB"
	}
}

// neighborAddrs: IPv4 management addresses from lldpRemManAddrTable indexes and cdpCacheAddress.
func neighborAddrs(vars []Var) []string {
	const manAddr = ".1.0.8802.1.1.2.1.4.2.1.3."
	const cdpAddr = ".1.3.6.1.4.1.9.9.23.1.2.1.1.4."
	set := map[string]bool{}
	for _, v := range vars {
		oid := v.OID
		if !strings.HasPrefix(oid, ".") {
			oid = "." + oid
		}
		switch {
		case strings.HasPrefix(oid, manAddr):
			// timeMark.localPort.remIndex.addrSubtype(1 = IPv4).length(4).a.b.c.d
			p := strings.Split(strings.TrimPrefix(oid, manAddr), ".")
			if len(p) >= 9 && p[3] == "1" && p[4] == "4" {
				if ip := dotted(p[5:9]); ip != "" {
					set[ip] = true
				}
			}
		case strings.HasPrefix(oid, cdpAddr):
			if b, ok := v.Value.([]byte); ok && len(b) == 4 {
				set[net.IP(b).String()] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for ip := range set {
		if a, err := netip.ParseAddr(ip); err == nil && !a.IsUnspecified() && !a.IsMulticast() {
			out = append(out, ip)
		}
	}
	sort.Strings(out)
	return out
}

func dotted(p []string) string {
	for _, x := range p {
		n, err := strconv.Atoi(x)
		if err != nil || n < 0 || n > 255 {
			return ""
		}
	}
	return strings.Join(p, ".")
}
