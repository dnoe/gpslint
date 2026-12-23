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
	"strconv"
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

// IngestConfig optionally points conformance at all protocol listeners for full socket-to-webhook E2E checks.
type IngestConfig struct {
	TeltonikaTCPAddr string
	TeltonikaUDPAddr string
	QueclinkTCPAddr  string
	GT06TCPAddr      string
	CalAmpUDPAddr    string
	AutoTCPAddr      string
	IMEI             string
	AltIMEI          string // Optional second IMEI (e.g. leading-zero 013950001234567)
	WebhookWaiter    func(ctx context.Context, minCount int) ([]ReceivedWebhook, error)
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
	Ingest        *IngestConfig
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

// Run executes offline golden vectors plus optional public/auth HTTP and multi-protocol TCP/UDP E2E checks.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	corpus, err := LoadCorpus()
	if err != nil {
		return nil, err
	}
	prof := strings.ToLower(strings.TrimSpace(cfg.Profile))
	if prof == "" {
		if cfg.BaseURL != "" && cfg.APIKey != "" {
			prof = "all"
		} else if cfg.RequireAuth && (cfg.BaseURL != "" || cfg.WebURL != "") {
			prof = "zero-cost"
		} else if cfg.BaseURL != "" || cfg.WebURL != "" {
			prof = "public"
		} else {
			prof = "offline"
		}
	}
	switch prof {
	case "offline", "public", "zero-cost", "all":
	default:
		return nil, fmt.Errorf("unknown conformance profile %q (expected offline, public, zero-cost, or all)", prof)
	}

	webURL := strings.TrimRight(strings.TrimSpace(cfg.WebURL), "/")
	apiURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if prof != "offline" && webURL == "" && apiURL == "" {
		apiURL = "https://api.gpshook.dev"
		webURL = "https://gpshook.dev"
	}
	if webURL == "" {
		webURL = apiURL
	}
	if apiURL == "" {
		apiURL = webURL
	}

	rep := &Report{
		TargetURL: apiURL,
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

	if cfg.RequireAuth && prof == "offline" && cfg.APIKey == "" {
		record(CheckResult{Name: "auth/api_key_required", Category: "auth", Passed: false, Detail: "API key required when --require-auth is set"})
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
		if prof == "public" && cfg.RequireAuth && cfg.APIKey == "" {
			record(CheckResult{Name: "auth/api_key_required", Category: "auth", Passed: false, Detail: "API key required when --require-auth is set"})
		}
		if apiURL != "" && (prof == "zero-cost" || prof == "all") && (cfg.APIKey != "" || cfg.RequireAuth || cfg.StrictBilling) {
			runAuthenticatedChecks(ctx, client, apiURL, cfg.APIKey, prof == "all", cfg.StrictBilling, record)
		}
	}

	if cfg.TCP != nil && strings.TrimSpace(cfg.TCP.Addr) != "" {
		runTCPChecks(ctx, cfg.TCP, record)
	}
	if cfg.Ingest != nil {
		runIngestChecks(ctx, cfg.Ingest, record)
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
			if gc.ExpectErrorCode != "" {
				found := false
				for _, d := range rep.Diagnostics {
					if d.Code == gc.ExpectErrorCode {
						found = true
						break
					}
				}
				if !found {
					return fmt.Errorf("expected diagnostic %q, got %+v", gc.ExpectErrorCode, rep.Diagnostics)
				}
			}
			if gc.ExpectOK {
				fr, err := frame.DecodeInput([]byte(gc.Input), gc.Proto)
				if err != nil {
					return fmt.Errorf("DecodeInput: %w", err)
				}
				if gc.ExpectProto != "" && fr.Protocol != gc.ExpectProto {
					return fmt.Errorf("protocol=%s want %s", fr.Protocol, gc.ExpectProto)
				}
				if gc.ExpectIMEI != "" && fr.IMEI != gc.ExpectIMEI {
					return fmt.Errorf("imei=%q want %q", fr.IMEI, gc.ExpectIMEI)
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
				if gc.ExpectCommandText != "" {
					if fr.Command == nil || fr.Command.Text != gc.ExpectCommandText {
						return fmt.Errorf("command=%+v want text %q", fr.Command, gc.ExpectCommandText)
					}
				}
				if len(fr.Records) > 0 {
					r0 := fr.Records[0]
					if gc.ExpectLatE7 != nil && r0.GNSS.LatE7 != *gc.ExpectLatE7 {
						return fmt.Errorf("lat_e7=%d want %d", r0.GNSS.LatE7, *gc.ExpectLatE7)
					}
					if gc.ExpectLonE7 != nil && r0.GNSS.LonE7 != *gc.ExpectLonE7 {
						return fmt.Errorf("lon_e7=%d want %d", r0.GNSS.LonE7, *gc.ExpectLonE7)
					}
					if gc.ExpectFixValid != nil && r0.GNSS.FixValid != *gc.ExpectFixValid {
						return fmt.Errorf("fix_valid=%v want %v", r0.GNSS.FixValid, *gc.ExpectFixValid)
					}
					if gc.ExpectAlarmCode != nil && r0.AlarmCode != *gc.ExpectAlarmCode {
						return fmt.Errorf("alarm_code=%d want %d", r0.AlarmCode, *gc.ExpectAlarmCode)
					}
					for _, wantEv := range gc.ExpectEvents {
						hasEv := false
						for _, ev := range r0.Events {
							if ev == wantEv {
								hasEv = true
								break
							}
						}
						if !hasEv {
							return fmt.Errorf("missing expected event %q in %v", wantEv, r0.Events)
						}
					}
				}
				redacted, err := frame.Redact([]byte(gc.Input), gc.Proto)
				if err != nil {
					return fmt.Errorf("Redact: %w", err)
				}
				redChk, err := frame.Check(redacted, gc.Proto)
				if err != nil || !redChk.OK {
					return fmt.Errorf("Check(Redact) failed: %+v err=%v", redChk, err)
				}
				if fr.IMEI != "" && fr.IMEI != frame.SyntheticSafeIMEI {
					redWire, _ := frame.NormalizeInput(redacted)
					if bytes.Contains(redWire, []byte(fr.IMEI)) {
						return fmt.Errorf("original IMEI %s leaked in redacted packet", fr.IMEI)
					}
					if bcd, berr := frame.EncodeIMEIBCD(fr.IMEI); berr == nil && bytes.Contains(redWire, bcd) {
						return fmt.Errorf("original BCD IMEI %s leaked in redacted packet", fr.IMEI)
					}
					if bcdF, berr := frame.EncodeIMEIBCDTrailingF(fr.IMEI); berr == nil && bytes.Contains(redWire, bcdF) {
						return fmt.Errorf("original trailing-F BCD IMEI %s leaked in redacted packet", fr.IMEI)
					}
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

type usageSnapshot struct {
	PacketsUsed     int64 `json:"packets_used"`
	ActiveDevices   int64 `json:"active_devices"`
	MaxDevices      int64 `json:"max_devices"`
	PacketsIncluded int64 `json:"packets_included"`
}

func fetchUsageSnapshot(ctx context.Context, client *http.Client, apiURL, apiKey string) (usageSnapshot, error) {
	var snap usageSnapshot
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+"/v1/usage", nil)
	if err != nil {
		return snap, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := client.Do(req)
	if err != nil {
		return snap, err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return snap, fmt.Errorf("GET /v1/usage status=%d", resp.StatusCode)
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return snap, fmt.Errorf("parse /v1/usage JSON: %w", err)
	}
	return snap, nil
}

func runAuthenticatedChecks(ctx context.Context, client *http.Client, apiURL, apiKey string, includeDecode, strictBilling bool, record func(CheckResult)) {
	if strings.TrimSpace(apiKey) == "" {
		record(CheckResult{
			Name:     "auth/api_key_required",
			Category: "auth",
			Passed:   false,
			Detail:   "API key is required for authenticated / strict-billing checks (set GPSHOOK_API_KEY or --api-key)",
		})
		return
	}
	var beforeUsage usageSnapshot
	var haveBeforeUsage bool
	record(timedCheck("auth/usage", "auth", func() error {
		snap, err := fetchUsageSnapshot(ctx, client, apiURL, apiKey)
		if err != nil {
			return err
		}
		beforeUsage = snap
		haveBeforeUsage = true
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
				if strictBilling {
					for _, hdr := range []string{"X-Active-Devices", "X-Period-Packets-Used"} {
						val := strings.TrimSpace(resp.Header.Get(hdr))
						if val == "" {
							return fmt.Errorf("POST /v1/decode format=%s missing %s header", fmtName, hdr)
						}
						n, perr := strconv.ParseInt(val, 10, 64)
						if perr != nil || n < 0 {
							return fmt.Errorf("POST /v1/decode format=%s invalid %s=%q", fmtName, hdr, val)
						}
					}
				}
			}
			return nil
		}))
	}

	if strictBilling {
		record(timedCheck("auth/strict_billing_invariants", "auth", func() error {
			if !haveBeforeUsage {
				return fmt.Errorf("initial /v1/usage check did not succeed")
			}
			afterUsage, err := fetchUsageSnapshot(ctx, client, apiURL, apiKey)
			if err != nil {
				return err
			}
			if afterUsage.ActiveDevices < 0 || afterUsage.MaxDevices < 0 {
				return fmt.Errorf("invalid negative usage fields: %+v", afterUsage)
			}
			if !includeDecode {
				if afterUsage.PacketsUsed != beforeUsage.PacketsUsed {
					return fmt.Errorf("zero-cost profile changed packets_used from %d to %d", beforeUsage.PacketsUsed, afterUsage.PacketsUsed)
				}
			} else if afterUsage.PacketsUsed < beforeUsage.PacketsUsed+2 {
				return fmt.Errorf("all profile packets_used=%d, want >= %d (before=%d + 2 decodes)", afterUsage.PacketsUsed, beforeUsage.PacketsUsed+2, beforeUsage.PacketsUsed)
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

func runIngestChecks(ctx context.Context, cfg *IngestConfig, record func(CheckResult)) {
	imei := cfg.IMEI
	if imei == "" {
		imei = frame.SyntheticSafeIMEI
	}
	altIMEI := cfg.AltIMEI
	if altIMEI == "" {
		altIMEI = imei
	}

	baselineHooks := 0
	if cfg.WebhookWaiter != nil {
		if existing, err := cfg.WebhookWaiter(ctx, 0); err == nil {
			baselineHooks = len(existing)
		}
	}
	expectedNewHooks := 0

	if cfg.TeltonikaTCPAddr != "" {
		expectedNewHooks += 4 // 3 records + 1 Codec 12 command response
		record(timedCheck("ingest/teltonika_tcp_multirecord_split_and_codec12", "ingest", func() error {
			conn, err := net.DialTimeout("tcp", cfg.TeltonikaTCPAddr, 5*time.Second)
			if err != nil {
				return err
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

			hs := make([]byte, 17)
			binary.BigEndian.PutUint16(hs[:2], 15)
			copy(hs[2:], []byte(imei))
			_, _ = conn.Write(hs[:3])
			time.Sleep(10 * time.Millisecond)
			_, _ = conn.Write(hs[3:])
			var hsAck [1]byte
			if _, err := io.ReadFull(conn, hsAck[:]); err != nil || hsAck[0] != 0x01 {
				return fmt.Errorf("handshake ack=%X err=%v", hsAck, err)
			}

			recs := []frame.Record{
				{TimestampMs: 1796847301000, Priority: 1, EventIOID: 239, GNSS: frame.GNSSElement{LatE7: 374219983, LonE7: -1220840000, Satellites: 12}, IO: []frame.IOElement{{ID: 239, Size: 1, UintVal: 1}}},
				{TimestampMs: 1796847302000, Priority: 1, EventIOID: 81, GNSS: frame.GNSSElement{LatE7: 374220100, LonE7: -1220840200, Satellites: 12}, IO: []frame.IOElement{{ID: 81, Size: 1, UintVal: 135}}},
				{TimestampMs: 1796847303000, Priority: 1, EventIOID: 25, GNSS: frame.GNSSElement{LatE7: 374220200, LonE7: -1220840400, Satellites: 12}, IO: []frame.IOElement{{ID: 25, Size: 2, Signed: true, IntVal: -1845}}},
			}
			avl, _ := frame.EncodeTeltonikaCodec8E(recs)
			c12 := frame.BuildTeltonikaCodec12Frame(0x06, "Ver:03.29")
			batch := append(append([]byte(nil), avl...), c12...)
			_, _ = conn.Write(batch[:25])
			time.Sleep(10 * time.Millisecond)
			_, _ = conn.Write(batch[25:])

			var recAck [4]byte
			if _, err := io.ReadFull(conn, recAck[:]); err != nil {
				return err
			}
			if got := binary.BigEndian.Uint32(recAck[:]); got != 3 {
				return fmt.Errorf("record ack=%d want 3", got)
			}
			return nil
		}))
	}

	if cfg.TeltonikaUDPAddr != "" {
		expectedNewHooks += 2
		record(timedCheck("ingest/teltonika_udp_7byte_ack", "ingest", func() error {
			conn, err := net.DialTimeout("udp", cfg.TeltonikaUDPAddr, 5*time.Second)
			if err != nil {
				return err
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			recs := []frame.Record{
				{TimestampMs: 1796847304000, Priority: 1, EventIOID: 239, GNSS: frame.GNSSElement{LatE7: 374219983, LonE7: -1220840000, Satellites: 12}, IO: []frame.IOElement{{ID: 239, Size: 1, UintVal: 1}}},
				{TimestampMs: 1796847305000, Priority: 1, EventIOID: 240, GNSS: frame.GNSSElement{LatE7: 374220500, LonE7: -1220840500, Satellites: 11}, IO: []frame.IOElement{{ID: 240, Size: 1, UintVal: 1}}},
			}
			pkt, err := frame.EncodeTeltonikaUDP(0xCAFE, 0x09, imei, 0x8E, recs)
			if err != nil {
				return err
			}
			if _, err := conn.Write(pkt); err != nil {
				return err
			}
			var ack [7]byte
			if _, err := io.ReadFull(conn, ack[:]); err != nil {
				return err
			}
			if got := strings.ToUpper(hex.EncodeToString(ack[:])); got != "0005CAFE010902" {
				return fmt.Errorf("udp ack=%s want 0005CAFE010902", got)
			}
			return nil
		}))
	}

	if cfg.QueclinkTCPAddr != "" {
		expectedNewHooks += 3 // 2-fix GTFRI + 1-fix BUFF
		record(timedCheck("ingest/queclink_tcp_multifix_gthbd_coalesced", "ingest", func() error {
			conn, err := net.DialTimeout("tcp", cfg.QueclinkTCPAddr, 5*time.Second)
			if err != nil {
				return err
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			hb := fmt.Sprintf("+ACK:GTHBD,060100,%s,,20261209201502,001F$", imei)
			if _, err := conn.Write([]byte(hb)); err != nil {
				return err
			}
			buf := make([]byte, 256)
			n, err := conn.Read(buf)
			if err != nil || string(buf[:n]) != "+SACK:GTHBD,060100,001F$" {
				return fmt.Errorf("heartbeat sack=%q err=%v", string(buf[:n]), err)
			}

			f1 := fmt.Sprintf("+RESP:GTFRI,060100,%s,,0,0,1,2,0.9,55.0,90,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,003C,00,1.1,60.0,95,20.0,-122.085000,37.423000,20261209201510,0310,0410,1A2B,003C,00,14281.5,,98,210100,20261209201512,0020$", imei)
			f2 := fmt.Sprintf("+BUFF:GTFRI,060100,%s,,0,0,1,1,0.9,64.5,274,18.0,-122.086000,37.424000,20261209201520,0310,0410,1A2B,003C,14281.8,,98,210100,20261209201522,0021$", imei)
			if _, err := conn.Write([]byte(f1 + "\r\n" + f2)); err != nil {
				return err
			}
			got := ""
			for !strings.Contains(got, "+SACK:0020$") || !strings.Contains(got, "+SACK:0021$") {
				n, err := conn.Read(buf)
				if err != nil {
					return fmt.Errorf("queclink coalesced sack read err=%v got=%q", err, got)
				}
				got += string(buf[:n])
			}
			return nil
		}))
	}

	if cfg.GT06TCPAddr != "" {
		expectedNewHooks += 2 // 0x22 + 0x26
		record(timedCheck("ingest/gt06_tcp_login_0x22_0x26", "ingest", func() error {
			conn, err := net.DialTimeout("tcp", cfg.GT06TCPAddr, 5*time.Second)
			if err != nil {
				return err
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			bcd, _ := frame.EncodeIMEIBCD(imei)
			login := make([]byte, 18)
			login[0], login[1], login[2], login[3] = 0x78, 0x78, 0x0D, 0x01
			copy(login[4:12], bcd)
			binary.BigEndian.PutUint16(login[12:14], 1)
			binary.BigEndian.PutUint16(login[14:16], frame.CRCITU(login[2:14]))
			login[16], login[17] = 0x0D, 0x0A
			if _, err := conn.Write(login); err != nil {
				return err
			}
			var ack [10]byte
			if _, err := io.ReadFull(conn, ack[:]); err != nil || !bytes.Equal(ack[:], frame.BuildGT06ACK(0x01, 1)) {
				return fmt.Errorf("gt06 login ack=%X err=%v", ack, err)
			}

			// 0x22 Extended location with ACC + Mileage
			c22 := make([]byte, 33)
			c22[0], c22[1], c22[2], c22[3], c22[4], c22[5] = 26, 12, 9, 20, 15, 0
			c22[6] = 0xCC
			binary.BigEndian.PutUint32(c22[7:11], 67355970)
			binary.BigEndian.PutUint32(c22[11:15], 219751200)
			c22[15] = 64
			binary.BigEndian.PutUint16(c22[16:18], (1<<12)|(1<<11)|(1<<10)|274)
			c22[26] = 0x01
			binary.BigEndian.PutUint32(c22[29:33], 1428100)
			pktLen := 1 + len(c22) + 4
			gt22 := make([]byte, 2+1+pktLen+2)
			gt22[0], gt22[1], gt22[2], gt22[3] = 0x78, 0x78, byte(pktLen), 0x22
			copy(gt22[4:4+len(c22)], c22)
			binary.BigEndian.PutUint16(gt22[4+len(c22):6+len(c22)], 2)
			ce := 6 + len(c22)
			binary.BigEndian.PutUint16(gt22[ce:ce+2], frame.CRCITU(gt22[2:ce]))
			gt22[ce+2], gt22[ce+3] = 0x0D, 0x0A

			// 0x26 LBS-relative Overspeed alarm
			c26 := make([]byte, 32)
			copy(c26[:18], c22[:18])
			c26[18] = 0x09
			c26[27], c26[28], c26[29], c26[30], c26[31] = 0x46, 0x05, 0x04, 0x06, 0x02
			pktLen26 := 1 + len(c26) + 4
			gt26 := make([]byte, 2+1+pktLen26+2)
			gt26[0], gt26[1], gt26[2], gt26[3] = 0x78, 0x78, byte(pktLen26), 0x26
			copy(gt26[4:4+len(c26)], c26)
			binary.BigEndian.PutUint16(gt26[4+len(c26):6+len(c26)], 3)
			ce26 := 6 + len(c26)
			binary.BigEndian.PutUint16(gt26[ce26:ce26+2], frame.CRCITU(gt26[2:ce26]))
			gt26[ce26+2], gt26[ce26+3] = 0x0D, 0x0A

			// Coalesce 0x22 and 0x26 back-to-back
			_, _ = conn.Write(append(gt22, gt26...))
			if _, err := io.ReadFull(conn, ack[:]); err != nil || !bytes.Equal(ack[:], frame.BuildGT06ACK(0x22, 2)) {
				return fmt.Errorf("gt06 0x22 ack=%X err=%v", ack, err)
			}
			if _, err := io.ReadFull(conn, ack[:]); err != nil || !bytes.Equal(ack[:], frame.BuildGT06ACK(0x26, 3)) {
				return fmt.Errorf("gt06 0x26 ack=%X err=%v", ack, err)
			}
			return nil
		}))
	}

	if cfg.CalAmpUDPAddr != "" {
		expectedNewHooks += 2 // Type 2 + Type 10
		record(timedCheck("ingest/calamp_udp_type2_and_type10", "ingest", func() error {
			conn, err := net.DialTimeout("udp", cfg.CalAmpUDPAddr, 5*time.Second)
			if err != nil {
				return err
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			bcd, _ := frame.EncodeIMEIBCD(altIMEI)
			t2 := make([]byte, 0, 56)
			t2 = append(t2, 0x83, 0x08)
			t2 = append(t2, bcd...)
			t2 = append(t2, 0x01, 0x02, 0x01, 0x02, 0x00, 0x37)
			var ev2 [38]byte
			binary.BigEndian.PutUint32(ev2[0:4], 1796847306)
			binary.BigEndian.PutUint32(ev2[4:8], 1796847306)
			binary.BigEndian.PutUint32(ev2[8:12], uint32(374219983))
			lon := int32(-1220840000)
			binary.BigEndian.PutUint32(ev2[12:16], uint32(lon))
			ev2[26], ev2[33], ev2[34], ev2[37] = 10, 9, 1, 7
			t2 = append(t2, ev2[:]...)

			if _, err := conn.Write(t2); err != nil {
				return err
			}
			var ackBuf [64]byte
			n, err := conn.Read(ackBuf[:])
			if err != nil || n < 18 || ackBuf[12] != 0x02 || ackBuf[15] != 0x37 {
				return fmt.Errorf("calamp Type 2 ack len=%d ack=%X err=%v", n, ackBuf[:n], err)
			}

			t10 := make([]byte, 0, 36)
			t10 = append(t10, 0x83, 0x08)
			t10 = append(t10, bcd...)
			t10 = append(t10, 0x01, 0x02, 0x01, 0x0A, 0x00, 0x38)
			var ev10 [19]byte
			binary.BigEndian.PutUint32(ev10[0:4], 1796847307)
			binary.BigEndian.PutUint32(ev10[4:8], uint32(374220100))
			binary.BigEndian.PutUint32(ev10[8:12], uint32(lon))
			ev10[15], ev10[17], ev10[18] = 9, 1, 11
			t10 = append(t10, ev10[:]...)
			if _, err := conn.Write(t10); err != nil {
				return err
			}
			n, err = conn.Read(ackBuf[:])
			if err != nil || n < 18 || ackBuf[12] != 0x02 || ackBuf[15] != 0x38 {
				return fmt.Errorf("calamp Type 10 ack len=%d ack=%X err=%v", n, ackBuf[:n], err)
			}
			return nil
		}))
	}

	if cfg.AutoTCPAddr != "" {
		expectedNewHooks += 2 // Teltonika 1 + Queclink 1
		record(timedCheck("ingest/auto_tcp_multi_protocol", "ingest", func() error {
			// Teltonika via auto-detect
			c1, err := net.DialTimeout("tcp", cfg.AutoTCPAddr, 5*time.Second)
			if err != nil {
				return err
			}
			_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
			hs := make([]byte, 17)
			binary.BigEndian.PutUint16(hs[:2], 15)
			copy(hs[2:], []byte(imei))
			_, _ = c1.Write(hs)
			var hsAck [1]byte
			if _, err := io.ReadFull(c1, hsAck[:]); err != nil || hsAck[0] != 0x01 {
				_ = c1.Close()
				return fmt.Errorf("auto teltonika handshake ack=%X err=%v", hsAck, err)
			}
			w1, _ := frame.EncodeTeltonikaCodec8E([]frame.Record{{TimestampMs: 1796847308000, Priority: 1, EventIOID: 239, GNSS: frame.GNSSElement{LatE7: 374219983, LonE7: -1220840000, Satellites: 12}, IO: []frame.IOElement{{ID: 239, Size: 1, UintVal: 1}}}})
			_, _ = c1.Write(w1)
			var rAck [4]byte
			if _, err := io.ReadFull(c1, rAck[:]); err != nil || binary.BigEndian.Uint32(rAck[:]) != 1 {
				_ = c1.Close()
				return fmt.Errorf("auto teltonika rec ack=%X err=%v", rAck, err)
			}
			_ = c1.Close()

			// Queclink via auto-detect
			c2, err := net.DialTimeout("tcp", cfg.AutoTCPAddr, 5*time.Second)
			if err != nil {
				return err
			}
			_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
			q := fmt.Sprintf("+RESP:GTFRI,060100,%s,,0,0,1,1,0.9,64.5,274,18.0,-122.084000,37.421998,20261209201530,0310,0410,1A2B,003C,14281.0,,98,210100,20261209201531,0099$", imei)
			_, _ = c2.Write([]byte(q))
			buf := make([]byte, 64)
			n, err := c2.Read(buf)
			_ = c2.Close()
			if err != nil || !strings.Contains(string(buf[:n]), "+SACK:0099$") {
				return fmt.Errorf("auto queclink sack=%q err=%v", string(buf[:n]), err)
			}
			return nil
		}))
	}

	if cfg.WebhookWaiter != nil && expectedNewHooks > 0 {
		record(timedCheck("ingest/webhooks_delivered_for_all_protocols", "ingest", func() error {
			hooks, err := cfg.WebhookWaiter(ctx, baselineHooks+expectedNewHooks)
			if err != nil {
				return fmt.Errorf("wait %d webhooks: %w", baselineHooks+expectedNewHooks, err)
			}
			if len(hooks) < baselineHooks+expectedNewHooks {
				return fmt.Errorf("got %d webhooks, want >= %d", len(hooks), baselineHooks+expectedNewHooks)
			}
			return nil
		}))
	}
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
