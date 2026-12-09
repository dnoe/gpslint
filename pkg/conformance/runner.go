package conformance

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/dnoe/gpslint/pkg/frame"
)

// ReceivedWebhook is captured by caller-provided WebhookWaiter during E2E conformance tests.
type ReceivedWebhook struct {
	Signature string
	Event     string
	EventID   string
	Body      []byte
}

// TCPConfig optionally points conformance at a live Teltonika TCP port + webhook waiter.
type TCPConfig struct {
	Addr          string
	IMEI          string
	WebhookSecret string
	WebhookWaiter func(ctx context.Context, minCount int) ([]ReceivedWebhook, error)
}

// Config configures which conformance profile runs.
type Config struct {
	BaseURL       string
	WebURL        string
	APIKey        string
	Profile       string // "offline", "public", "zero-cost", "all"
	RequireAuth   bool
	StrictBilling bool
	HTTPClient    *http.Client
	TCP           *TCPConfig
}

// CheckResult reports the status of one conformance check.
type CheckResult struct {
	Name       string `json:"name"`
	Category   string `json:"category"`
	Passed     bool   `json:"passed"`
	Skipped    bool   `json:"skipped,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	Detail     string `json:"detail,omitempty"`
}

// Report aggregates all conformance results.
type Report struct {
	TargetURL string        `json:"target_url,omitempty"`
	Profile   string        `json:"profile"`
	Passed    int           `json:"passed"`
	Failed    int           `json:"failed"`
	Skipped   int           `json:"skipped"`
	Results   []CheckResult `json:"results"`
}

func (r *Report) OK() bool {
	return r != nil && r.Failed == 0 && r.Passed > 0
}

// Run executes offline golden vectors plus optional public/auth HTTP and TCP E2E checks.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	corpus, err := LoadCorpus()
	if err != nil {
		return nil, err
	}
	prof := strings.ToLower(strings.TrimSpace(cfg.Profile))
	if prof == "" {
		if cfg.BaseURL != "" && cfg.APIKey != "" {
			prof = "all"
		} else if cfg.BaseURL != "" || cfg.WebURL != "" {
			prof = "public"
		} else {
			prof = "offline"
		}
	}

	rep := &Report{
		TargetURL: strings.TrimRight(cfg.BaseURL, "/"),
		Profile:   prof,
	}
	record := func(res CheckResult) {
		rep.Results = append(rep.Results, res)
		switch {
		case res.Skipped:
			rep.Skipped++
		case res.Passed:
			rep.Passed++
		default:
			rep.Failed++
		}
	}

	runOfflineChecks(corpus, record)

	webURL := strings.TrimRight(strings.TrimSpace(cfg.WebURL), "/")
	apiURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if webURL == "" {
		webURL = apiURL
	}
	if apiURL == "" {
		apiURL = webURL
	}

	if prof == "public" || prof == "zero-cost" || prof == "all" {
		client := cfg.HTTPClient
		if client == nil {
			client = &http.Client{
				Timeout: 10 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}
		if webURL != "" {
			runPublicChecks(ctx, client, webURL, apiURL, corpus, record)
		}
		if apiURL != "" && (prof == "zero-cost" || prof == "all") && (cfg.APIKey != "" || cfg.RequireAuth) {
			runAuthenticatedChecks(ctx, client, apiURL, cfg.APIKey, prof == "all", record)
		}
	}

	if cfg.TCP != nil && strings.TrimSpace(cfg.TCP.Addr) != "" {
		runTCPChecks(ctx, cfg.TCP, record)
	}

	return rep, nil
}

func runOfflineChecks(corpus *Corpus, record func(CheckResult)) {
	for _, gc := range corpus.Cases {
		gc := gc
		record(timedCheck("offline/"+gc.Name, "offline", func() error {
			if gc.Category == "imei" {
				info, err := frame.ValidateIMEI(gc.Input)
				if err != nil && !gc.ExpectOK {
					return nil
				}
				if err != nil {
					return err
				}
				if info.Valid != gc.ExpectOK {
					return fmt.Errorf("IMEI %s valid=%v, want %v", gc.Input, info.Valid, gc.ExpectOK)
				}
				return nil
			}
			rep, err := frame.Check([]byte(gc.Input), gc.Proto)
			if err != nil {
				if !gc.ExpectOK {
					return nil
				}
				return err
			}
			if rep.OK != gc.ExpectOK {
				return fmt.Errorf("Check().OK=%v, want %v (diags=%+v)", rep.OK, gc.ExpectOK, rep.Diagnostics)
			}
			if gc.ExpectOK {
				fr, err := frame.DecodeInput([]byte(gc.Input), gc.Proto)
				if err != nil {
					return fmt.Errorf("DecodeInput: %w", err)
				}
				if fr.CRCOK != gc.ExpectCRCOK {
					return fmt.Errorf("CRCOK=%v want %v", fr.CRCOK, gc.ExpectCRCOK)
				}
				if len(fr.Records) != gc.ExpectRecords {
					return fmt.Errorf("records=%d want %d", len(fr.Records), gc.ExpectRecords)
				}
				if gc.ExpectAckHex != "" && !strings.EqualFold(fr.AckHex, gc.ExpectAckHex) {
					return fmt.Errorf("ack_hex=%s want %s", fr.AckHex, gc.ExpectAckHex)
				}
				if gc.ExpectAckText != "" && fr.AckASCII != gc.ExpectAckText {
					return fmt.Errorf("ack_ascii=%q want %q", fr.AckASCII, gc.ExpectAckText)
				}
				if gc.ExpectLatE7 != 0 && len(fr.Records) > 0 && fr.Records[0].GNSS.LatE7 != gc.ExpectLatE7 {
					return fmt.Errorf("lat_e7=%d want %d", fr.Records[0].GNSS.LatE7, gc.ExpectLatE7)
				}
				redacted, err := frame.Redact([]byte(gc.Input), gc.Proto)
				if err != nil {
					return fmt.Errorf("Redact: %w", err)
				}
				redChk, err := frame.Check(redacted, gc.Proto)
				if err != nil || !redChk.OK {
					return fmt.Errorf("Check(Redact) failed: %+v err=%v", redChk, err)
				}
			}
			return nil
		}))
	}
}

func runPublicChecks(ctx context.Context, client *http.Client, webURL, apiURL string, corpus *Corpus, record func(CheckResult)) {
	docPaths := []string{
		"/", "/docs", "/terms", "/privacy", "/openapi.json", "/llms.txt", "/robots.txt", "/sitemap.xml", "/favicon.svg",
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
		"/docs/gpshook-vs-flespi-vs-self-hosted-traccar",
	}
	for _, p := range docPaths {
		p := p
		record(timedCheck("public/get"+p, "public", func() error {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, webURL+p, nil)
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512*1024))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("GET %s status %d, want 200", p, resp.StatusCode)
			}
			return nil
		}))
	}

	// Fail-closed checks: /varz and /statusz must return 403 + Cache-Control: no-store
	for _, p := range []string{"/varz", "/statusz"} {
		p := p
		record(timedCheck("public/failclosed"+p, "public", func() error {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, webURL+p, nil)
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				return fmt.Errorf("GET %s unauth status=%d, want 403", p, resp.StatusCode)
			}
			if !strings.Contains(strings.ToLower(resp.Header.Get("Cache-Control")), "no-store") {
				return fmt.Errorf("GET %s missing Cache-Control: no-store (%q)", p, resp.Header.Get("Cache-Control"))
			}
			return nil
		}))
	}

	record(timedCheck("public/healthz", "public", func() error {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, webURL+"/healthz", nil)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("GET /healthz status %d", resp.StatusCode)
		}
		return nil
	}))

	record(timedCheck("public/decode_unauth_401", "public", func() error {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/v1/decode", strings.NewReader("test"))
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			return fmt.Errorf("POST /v1/decode unauth status=%d, want 401", resp.StatusCode)
		}
		return nil
	}))

	for _, gc := range corpus.Cases {
		if !gc.ExpectPublic {
			continue
		}
		gc := gc
		record(timedCheck("public/demo/"+gc.Name, "public", func() error {
			bodyBytes, _ := json.Marshal(map[string]string{
				"packet": gc.Input,
				"proto":  string(gc.Proto),
			})
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/v1/demo/inspect", bytes.NewReader(bodyBytes))
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("demo inspect status=%d body=%s", resp.StatusCode, string(raw))
			}
			var decoded struct {
				Check struct {
					OK bool `json:"ok"`
				} `json:"check"`
			}
			if err := json.Unmarshal(raw, &decoded); err != nil {
				return err
			}
			if decoded.Check.OK != gc.ExpectOK {
				return fmt.Errorf("demo check.ok=%v want %v", decoded.Check.OK, gc.ExpectOK)
			}
			return nil
		}))
	}
}

func runAuthenticatedChecks(ctx context.Context, client *http.Client, apiURL, apiKey string, includeDecode bool, record func(CheckResult)) {
	record(timedCheck("auth/usage", "auth", func() error {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+"/v1/usage", nil)
		req.Header.Set("Authorization", "Bearer "+apiKey)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("GET /v1/usage status=%d", resp.StatusCode)
		}
		return nil
	}))

	if includeDecode {
		record(timedCheck("auth/decode_canonical_and_geojson", "auth", func() error {
			wire, _ := frame.EncodeTeltonikaCodec8E([]frame.Record{{
				TimestampMs: 1796847300000,
				Priority:    1,
				EventIOID:   239,
				GNSS:        frame.GNSSElement{LatE7: 374219983, LonE7: -1220840000, AltitudeM: 18, HeadingDeg: 274, SpeedKmhX10: 640, Satellites: 14},
				IO:          []frame.IOElement{{ID: 239, Size: 1, UintVal: 1, IntVal: 1}},
			}})
			hexBody := strings.ToUpper(hex.EncodeToString(wire))
			for _, fmtName := range []string{"canonical", "geojson"} {
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/v1/decode?proto=teltonika&format="+fmtName, strings.NewReader(hexBody))
				req.Header.Set("Authorization", "Bearer "+apiKey)
				resp, err := client.Do(req)
				if err != nil {
					return err
				}
				raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					return fmt.Errorf("POST /v1/decode format=%s status=%d body=%s", fmtName, resp.StatusCode, string(raw))
				}
			}
			return nil
		}))
	}
}

func runTCPChecks(ctx context.Context, tcpCfg *TCPConfig, record func(CheckResult)) {
	record(timedCheck("tcp/teltonika_handshake_avl_ack_webhook", "tcp", func() error {
		conn, err := net.DialTimeout("tcp", tcpCfg.Addr, 5*time.Second)
		if err != nil {
			return fmt.Errorf("dial %s: %w", tcpCfg.Addr, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

		imei := tcpCfg.IMEI
		if imei == "" {
			imei = frame.SyntheticSafeIMEI
		}
		hs := make([]byte, 17)
		binary.BigEndian.PutUint16(hs[:2], 15)
		copy(hs[2:], []byte(imei))
		if _, err := conn.Write(hs); err != nil {
			return err
		}
		var hsAck [1]byte
		if _, err := io.ReadFull(conn, hsAck[:]); err != nil {
			return err
		}
		if hsAck[0] != 0x01 {
			return fmt.Errorf("handshake rejected: 0x%02X", hsAck[0])
		}

		wire, err := frame.EncodeTeltonikaCodec8E([]frame.Record{{
			TimestampMs: 1796847300000,
			Priority:    1,
			EventIOID:   239,
			GNSS:        frame.GNSSElement{LatE7: 374219983, LonE7: -1220840000, AltitudeM: 18, HeadingDeg: 274, SpeedKmhX10: 640, Satellites: 14},
			IO:          []frame.IOElement{{ID: 239, Size: 1, UintVal: 1, IntVal: 1}, {ID: 66, Size: 2, UintVal: 13840, IntVal: 13840}},
		}})
		if err != nil {
			return err
		}
		if _, err := conn.Write(wire); err != nil {
			return err
		}
		var recAck [4]byte
		if _, err := io.ReadFull(conn, recAck[:]); err != nil {
			return err
		}
		if binary.BigEndian.Uint32(recAck[:]) != 1 {
			return fmt.Errorf("record ack = %d, want 1", binary.BigEndian.Uint32(recAck[:]))
		}
		if tcpCfg.WebhookWaiter != nil {
			hooks, err := tcpCfg.WebhookWaiter(ctx, 1)
			if err != nil {
				return fmt.Errorf("webhook waiter: %w", err)
			}
			if len(hooks) == 0 || !strings.Contains(hooks[0].Signature, "v1=") {
				return fmt.Errorf("missing signed webhook delivery: %+v", hooks)
			}
		}
		return nil
	}))
}

func timedCheck(name, category string, fn func() error) CheckResult {
	start := time.Now()
	err := fn()
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return CheckResult{Name: name, Category: category, Passed: false, DurationMs: dur, Detail: err.Error()}
	}
	return CheckResult{Name: name, Category: category, Passed: true, DurationMs: dur}
}
