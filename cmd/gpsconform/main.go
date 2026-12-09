package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/dnoe/gpslint/pkg/conformance"
)

func main() {
	baseURL := flag.String("base-url", "", "API base URL (e.g. https://api.gpshook.dev)")
	webURL := flag.String("web-url", "", "Web base URL (e.g. https://gpshook.dev)")
	apiKey := flag.String("api-key", os.Getenv("GPSHOOK_API_KEY"), "Bearer API key")
	profile := flag.String("profile", "", "offline|public|zero-cost|all")
	tcpAddr := flag.String("tcp-addr", "", "Optional Teltonika TCP endpoint (e.g. 127.0.0.1:5027)")
	requireAuth := flag.Bool("require-auth", false, "fail if API key missing on zero-cost/all profile")
	strictBilling := flag.Bool("strict-billing", false, "verify usage headers and spend cap invariants")
	jsonOut := flag.Bool("json", false, "output JSON")
	flag.Parse()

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
