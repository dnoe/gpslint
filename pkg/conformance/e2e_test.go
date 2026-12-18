package conformance

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOfflineGoldenSuite(t *testing.T) {
	rep, err := Run(context.Background(), Config{Profile: "offline"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) < 110 {
		t.Fatalf("expected >= 110 conformance vectors, got %d", len(rep.Results))
	}
	for _, r := range rep.Results {
		if !r.Passed {
			t.Errorf("%s FAILED: %s", r.Name, r.Detail)
		}
	}
	if !rep.OK() {
		t.Fatalf("conformance report failed: passed=%d failed=%d", rep.Passed, rep.Failed)
	}
}

func TestConformanceProfileValidationAndStrictBilling(t *testing.T) {
	if _, err := Run(context.Background(), Config{Profile: "zerocost"}); err == nil {
		t.Fatal("expected error for unknown profile zerocost")
	}

	var packetsUsed atomic.Int64
	packetsUsed.Store(10)
	var emitBillingHeaders atomic.Bool
	emitBillingHeaders.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/docs", "/terms", "/privacy", "/openapi.json", "/llms.txt", "/robots.txt", "/sitemap.xml", "/favicon.svg",
			"/healthz",
			"/docs/teltonika-fmb-fmc-to-https-webhook-pipeline",
			"/docs/cold-chain-ble-1wire-temperature-webhooks",
			"/docs/mixed-fleet-teltonika-queclink-gt06-canonical-geojson",
			"/docs/downlink-gprs-commands-teltonika-codec-12-queclink",
			"/docs/teltonika-avl-io-id-reference-table",
			"/docs/teltonika-codec-8-vs-codec-8-extended-hex-breakdown",
			"/docs/teltonika-crc16-ibm-checksum-calculator",
			"/docs/concox-gt06-binary-protocol-7878-crc-itu",
			"/docs/queclink-atrack-gtfri-ascii-protocol-and-sack",
			"/docs/calamp-lmdirect-udp-options-header-ack",
			"/docs/imei-15-digit-luhn-check-digit-and-bcd-encoding",
			"/docs/gpshook-vs-flespi-vs-self-hosted-traccar":
			w.WriteHeader(http.StatusOK)
		case "/varz", "/statusz":
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
		case "/v1/demo/inspect":
			_, _ = w.Write([]byte(`{"check":{"ok":true}}`))
		case "/v1/usage":
			_, _ = w.Write([]byte(`{"packets_used":` + string(rune('0'+packetsUsed.Load()/10)) + string(rune('0'+packetsUsed.Load()%10)) + `,"active_devices":1,"max_devices":5,"packets_included":50000}`))
		case "/v1/decode":
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			packetsUsed.Add(1)
			if emitBillingHeaders.Load() {
				w.Header().Set("X-Active-Devices", "1")
				w.Header().Set("X-Period-Packets-Used", "11")
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Filter out public demo check mismatch on negative expect_public vectors by setting CheckRedirect-less client is fine,
	// or only verify auth/strict-billing results explicitly:
	repZC, err := Run(context.Background(), Config{
		BaseURL:       srv.URL,
		WebURL:        srv.URL,
		APIKey:        "gps_test_123",
		Profile:       "zero-cost",
		StrictBilling: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	foundStrict := false
	for _, res := range repZC.Results {
		if res.Name == "auth/strict_billing_invariants" {
			foundStrict = true
			if !res.Passed {
				t.Fatalf("zero-cost strict_billing_invariants failed: %s", res.Detail)
			}
		}
	}
	if !foundStrict {
		t.Fatal("missing auth/strict_billing_invariants check on zero-cost")
	}

	// Missing billing headers must fail strict billing on profile=all.
	emitBillingHeaders.Store(false)
	repAllFail, err := Run(context.Background(), Config{
		BaseURL:       srv.URL,
		WebURL:        srv.URL,
		APIKey:        "gps_test_123",
		Profile:       "all",
		StrictBilling: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	failedHeaderCheck := false
	for _, res := range repAllFail.Results {
		if res.Name == "auth/decode_canonical_and_geojson" && !res.Passed && strings.Contains(res.Detail, "X-Active-Devices") {
			failedHeaderCheck = true
		}
	}
	if !failedHeaderCheck {
		t.Fatalf("expected missing X-Active-Devices to fail strict billing")
	}
}
