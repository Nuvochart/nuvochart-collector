// Command nuvochart-collector reads LLDP and CDP neighbor tables over SNMP inside your network and
// sends them to Nuvochart, which draws (and keeps updating) the network diagram.
//
//	nuvochart-collector init   -config collector.json          write a sample config (mode 0600)
//	nuvochart-collector enrol  -config collector.json -code …  trade the one-time code for a token
//	nuvochart-collector run    -config collector.json          read the network and send one report
//	nuvochart-collector run    -config collector.json -every 1h
//	nuvochart-collector run    -config collector.json -dry-run report.json   read only, send nothing
//	nuvochart-collector send   -config collector.json report.json            send a saved report
//
// Security: it only reads (SNMP GET/GETNEXT/GETBULK of a fixed list of MIBs), only connects out over
// HTTPS, follows neighbors only inside the "allow" ranges, and never sends SNMP credentials anywhere.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"
)

var version = "0.2.0"

func usage() {
	fmt.Fprintln(os.Stderr, `Usage: nuvochart-collector <command> [flags]

Commands:
  init     write a sample config file (mode 0600)
  enrol    enrol this collector with the one-time code from Nuvochart → Integrations
  run      read the network and send a report (-every 1h to repeat, -dry-run FILE to send nothing)
  send     send a report saved with -dry-run (for networks where the reading machine has no internet)
  version  print the version

Run "nuvochart-collector <command> -h" for its flags.`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "enrol", "enroll":
		err = cmdEnrol(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "send":
		err = cmdSend(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println("nuvochart-collector", version, runtime.GOOS+"/"+runtime.GOARCH)
	case "-h", "--help", "help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
}

func warnf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "warning: %s\n", fmt.Sprintf(format, args...))
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	path := fs.String("config", "collector.json", "config file to write")
	_ = fs.Parse(args)
	if _, err := os.Stat(*path); err == nil {
		return fmt.Errorf("%s already exists", *path)
	}
	c := sampleConfig()
	if err := saveConfig(*path, &c); err != nil {
		return err
	}
	fmt.Printf("Wrote %s. Edit seeds, allow and credentials, then run: nuvochart-collector enrol -config %s -code <code>\n", *path, *path)
	return nil
}

func cmdEnrol(args []string) error {
	fs := flag.NewFlagSet("enrol", flag.ExitOnError)
	path := fs.String("config", "collector.json", "config file")
	code := fs.String("code", os.Getenv("NC_ENROL_CODE"), "one-time code from Nuvochart → Integrations (or NC_ENROL_CODE)")
	_ = fs.Parse(args)
	c, err := loadConfig(*path)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(*code, "ncce_") {
		return errors.New("pass the one-time code: -code ncce_…")
	}
	host, _ := os.Hostname()
	var out struct {
		Token        string `json:"token"`
		ConnectionID string `json:"connectionId"`
		Name         string `json:"name"`
	}
	if err := post(c.Server+"/api/collector/enrol", "", map[string]string{"code": *code, "hostname": host, "version": version}, &out); err != nil {
		return err
	}
	if !strings.HasPrefix(out.Token, "ncc_") {
		return errors.New("the server sent no token")
	}
	c.Token = out.Token
	if err := saveConfig(*path, c); err != nil {
		return err
	}
	fmt.Printf("Enrolled as %q. Try: nuvochart-collector run -config %s -dry-run report.json\n", out.Name, *path)
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	path := fs.String("config", "collector.json", "config file")
	every := fs.Duration("every", 0, "repeat at this interval (at least 15m), e.g. 1h; 0 = run once")
	dry := fs.String("dry-run", "", "write the report to this file (- for stdout) and send nothing")
	_ = fs.Parse(args)
	c, err := loadConfig(*path)
	if err != nil {
		return err
	}
	if err := c.checkSecrets(); err != nil {
		return err
	}
	if *dry == "" && c.Token == "" {
		return fmt.Errorf("not enrolled yet: run nuvochart-collector enrol -config %s -code <code>", *path)
	}
	if *every != 0 && *every < 15*time.Minute {
		return errors.New("-every must be at least 15m")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for {
		r := crawl(ctx, c, dialSNMP, logf)
		r.Collector.Version = version
		r.Collector.Hostname, _ = os.Hostname()
		logf("read %d devices, %d not answering", len(r.Walks), len(r.Errors))
		if *dry != "" {
			if err := writeReport(*dry, r); err != nil {
				return err
			}
		} else if err := sendReport(c, r); err != nil {
			if *every == 0 {
				return err
			}
			logf("send failed: %v", err)
		}
		if *every == 0 || ctx.Err() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*every):
		}
	}
}

func cmdSend(args []string) error {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	path := fs.String("config", "collector.json", "config file")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: nuvochart-collector send -config collector.json report.json")
	}
	c, err := loadConfig(*path)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	var r Report
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("%s is not a collector report: %w", fs.Arg(0), err)
	}
	return sendReport(c, &r)
}

func writeReport(path string, r *Report) error {
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if path == "-" {
		_, err = os.Stdout.Write(append(raw, '\n'))
		return err
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	logf("wrote %s (nothing was sent)", path)
	return nil
}

func sendReport(c *Config, r *Report) error {
	if c.Token == "" {
		return errors.New("not enrolled yet")
	}
	var out struct {
		Devices int `json:"devices"`
		Links   int `json:"links"`
		Routing int `json:"routing"`
		Added   int `json:"added"`
		Removed int `json:"removed"`
	}
	if err := post(c.Server+"/api/collector/report", c.Token, r, &out); err != nil {
		return err
	}
	logf("sent: %d devices, %d links, %d routing sessions and static routes (%d new, %d gone)", out.Devices, out.Links, out.Routing, out.Added, out.Removed)
	return nil
}

var client = &http.Client{
	Timeout: 2 * time.Minute,
	// Never follow a redirect with the token on it.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func post(url, token string, body, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	var last error
	for attempt := range 3 {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*attempt) * 5 * time.Second)
		}
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Header.Set("content-type", "application/json")
		req.Header.Set("user-agent", "nuvochart-collector/"+version)
		if token != "" {
			req.Header.Set("authorization", "Bearer "+token)
		}
		res, err := client.Do(req)
		if err != nil {
			last = err
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		res.Body.Close()
		if res.StatusCode >= 500 {
			last = fmt.Errorf("server error %d", res.StatusCode)
			continue
		}
		if res.StatusCode >= 300 {
			var e struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal(data, &e)
			if e.Error == "" {
				e.Error = http.StatusText(res.StatusCode)
			}
			return fmt.Errorf("%d: %s", res.StatusCode, e.Error)
		}
		return json.Unmarshal(data, out)
	}
	return last
}
