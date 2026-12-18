package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/dnoe/gpslint/pkg/conformance"
)

var (
	version = ""
	commit  = ""
)

func resolveVersionInfo() (string, string) {
	v := strings.TrimSpace(version)
	c := strings.TrimSpace(commit)
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v == "" {
			mv := strings.TrimSpace(bi.Main.Version)
			if mv != "" && mv != "(devel)" {
				v = strings.TrimPrefix(mv, "v")
			}
		}
		if c == "" {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" && s.Value != "" {
					if len(s.Value) > 7 {
						c = s.Value[:7]
					} else {
						c = s.Value
					}
					break
				}
			}
		}
	}
	if v == "" {
		v = "dev"
	}
	if c == "" {
		c = "dev"
	}
	return v, c
}

func main() {
	showVersion := flag.Bool("version", false, "print gpsconform version and exit")
	baseURL := flag.String("base-url", "", "API base URL (e.g. https://api.gpshook.dev)")
	webURL := flag.String("web-url", "", "Web base URL (e.g. https://gpshook.dev)")
	apiKey := flag.String("api-key", os.Getenv("GPSHOOK_API_KEY"), "Bearer API key")
	profile := flag.String("profile", "", "offline|public|zero-cost|all")
	tcpAddr := flag.String("tcp-addr", "", "Optional Teltonika TCP endpoint (e.g. 127.0.0.1:5027)")
	requireAuth := flag.Bool("require-auth", false, "fail if API key missing on zero-cost/all profile")
	strictBilling := flag.Bool("strict-billing", false, "verify usage headers and spend cap invariants")
	jsonOut := flag.Bool("json", false, "output JSON")
	flag.Parse()

	if *showVersion {
		v, c := resolveVersionInfo()
		fmt.Printf("gpsconform %s (%s)\n", v, c)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var tcpCfg *conformance.TCPConfig
	if *tcpAddr != "" {
		tcpCfg = &conformance.TCPConfig{Addr: *tcpAddr}
	}

	rep, err := conformance.Run(ctx, conformance.Config{
		BaseURL:       *baseURL,
		WebURL:        *webURL,
		APIKey:        *apiKey,
		Profile:       *profile,
		RequireAuth:   *requireAuth,
		StrictBilling: *strictBilling,
		TCP:           tcpCfg,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "gpsconform error: %v\n", err)
		os.Exit(2)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Printf("gpsconform profile=%s passed=%d failed=%d skipped=%d\n", rep.Profile, rep.Passed, rep.Failed, rep.Skipped)
		for _, r := range rep.Results {
			if !r.Passed {
				fmt.Printf("  FAIL [%s] %s (%dms): %s\n", r.Category, r.Name, r.DurationMs, r.Detail)
			}
		}
	}
	if !rep.OK() {
		os.Exit(1)
	}
}
