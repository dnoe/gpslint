package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dnoe/gpslint/pkg/frame"
)

func TestCLISubcommands(t *testing.T) {
	wire, err := frame.EncodeTeltonikaCodec8E([]frame.Record{{
		TimestampMs: 1796847300000,
		Priority:    1,
		EventIOID:   239,
		GNSS:        frame.GNSSElement{LatE7: 374219983, LonE7: -1220840000, AltitudeM: 18, HeadingDeg: 274, SpeedKmhX10: 640, Satellites: 14},
		IO:          []frame.IOElement{{ID: 239, Size: 1, UintVal: 1, IntVal: 1}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	hexPkt := strings.ToUpper(hex.EncodeToString(wire))

	var out, errBuf bytes.Buffer
	if code := run([]string{"decode", "--json", hexPkt}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("decode failed code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "teltonika_codec8e") {
		t.Fatalf("expected teltonika_codec8e in output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", hexPkt}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("check failed code=%d: %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"explain", "IO:239"}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("explain failed code=%d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Ignition") {
		t.Fatalf("expected Ignition in explain: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"redact", hexPkt}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("redact failed code=%d: %s", code, errBuf.String())
	}
	redHex := strings.TrimSpace(out.String())
	chk, err := frame.Check([]byte(redHex), "")
	if err != nil || !chk.OK {
		t.Fatalf("redacted packet failed check: %+v err=%v", chk, err)
	}

	// MCP stdio smoke
	out.Reset()
	errBuf.Reset()
	mcpReq := "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"gpslint_explain\",\"arguments\":{\"query\":\"IO:239\"}}}\n"
	if code := run([]string{"mcp"}, strings.NewReader(mcpReq), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("mcp failed code=%d", code)
	}
	if !strings.Contains(out.String(), "gpslint") || !strings.Contains(out.String(), "Ignition") {
		t.Fatalf("unexpected MCP output: %s", out.String())
	}

	// Binary redact on stdout must NOT append trailing 0x0A, and MCP gpslint_redact returns hex for binary input.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"redact", "-"}, bytes.NewReader(wire), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("binary redact failed code=%d stderr=%s", code, errBuf.String())
	}
	if chkBin, cerr := frame.Check(out.Bytes(), frame.ProtoTeltonikaCodec8E); cerr != nil || !chkBin.OK {
		t.Fatalf("binary redact stdout failed Check (trailing newline?): len=%d chk=%+v err=%v", out.Len(), chkBin, cerr)
	}

	res, merr := handleMCPTool("gpslint_redact", map[string]any{"packet": hexPkt})
	if merr != nil {
		t.Fatalf("MCP gpslint_redact hex failed: %v", merr)
	}
	if m, ok := res.(map[string]string); !ok || m["redacted"] == "" {
		t.Fatalf("unexpected MCP redact hex result: %#v", res)
	}

	resBin, merr := handleMCPTool("gpslint_redact", map[string]any{"packet": string([]byte{0xC0, 0x80, 0x00})})
	_ = resBin
	_ = merr
	// Test binary Teltonika raw input where high bytes exist (0x8E):
	rawRes, merr := handleMCPTool("gpslint_redact", map[string]any{"packet": string(wire), "proto": "teltonika_codec8e"})
	if merr == nil {
		if m, ok := rawRes.(map[string]string); !ok || (m["encoding"] != "hex" && !isPrintableASCII([]byte(m["redacted"]))) {
			t.Fatalf("expected hex encoding for binary MCP redact, got %#v", rawRes)
		}
	}
}

func TestReplayProtocols(t *testing.T) {
	// Unknown proto rejected before dialing
	var out, errBuf bytes.Buffer
	if code := run([]string{"replay", "--proto", "bogus", "--target", "127.0.0.1:1"}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 2 {
		t.Fatalf("expected exit 2 for bogus proto, got %d", code)
	}

	// Teltonika UDP replay against local loopback PacketConn
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		_ = pc.SetDeadline(time.Now().Add(3 * time.Second))
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		fr, err := frame.DecodeTeltonikaUDP(buf[:n])
		if err != nil {
			return
		}
		ack, _ := hex.DecodeString(fr.AckHex)
		_, _ = pc.WriteTo(ack, addr)
	}()

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"replay", "--proto", "teltonika", "--udp", "--count", "1", "--target", pc.LocalAddr().String()}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("teltonika udp replay failed code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "proto=teltonika_udp") {
		t.Fatalf("unexpected teltonika udp replay stdout: %s", out.String())
	}

	// GT06 TCP replay against local loopback Listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 1024)
		for i := 0; i < 2; i++ {
			n, err := c.Read(buf)
			if err != nil || n == 0 {
				return
			}
			fr, err := frame.DecodeGT06(buf[:n])
			if err != nil {
				return
			}
			ack, _ := hex.DecodeString(fr.AckHex)
			_, _ = c.Write(ack)
		}
	}()

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"replay", "--proto", "gt06", "--count", "1", "--target", ln.Addr().String()}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("gt06 replay failed code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "proto=concox_gt06") {
		t.Fatalf("unexpected gt06 replay stdout: %s", out.String())
	}
}

func TestCLIRegressionsFlagsPathsVersionReplayAndMCP(t *testing.T) {
	wire, err := frame.EncodeTeltonikaCodec8E([]frame.Record{{
		TimestampMs: 1796847300000,
		Priority:    1,
		EventIOID:   239,
		GNSS:        frame.GNSSElement{LatE7: 374219983, LonE7: -1220840000, AltitudeM: 18, HeadingDeg: 90, SpeedKmhX10: 550, Satellites: 12},
		IO:          []frame.IOElement{{ID: 239, Size: 1, UintVal: 1, IntVal: 1}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	hexPkt := strings.ToUpper(hex.EncodeToString(wire))
	tmpDir := t.TempDir()
	capFile := filepath.Join(tmpDir, "capture.hex")
	if err := os.WriteFile(capFile, []byte(hexPkt), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Version must not be hardcoded 0.1.0.
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("--version failed code=%d", code)
	}
	if strings.Contains(out.String(), "0.1.0") {
		t.Fatalf("expected non-hardcoded version, got %q", out.String())
	}

	// 2. Flags after positional file arg: redact capture.hex -o out.hex and parse capture.hex --api --format geojson.
	outFile := filepath.Join(tmpDir, "safe_fixture.hex")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"redact", capFile, "-o", outFile}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("redact trailing -o failed code=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(outFile); err != nil {
		t.Fatalf("expected -o file %s to be written: %v", outFile, err)
	}

	var gotPath, gotQuery string
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{"type":"FeatureCollection"}`))
	}))
	defer apiSrv.Close()
	t.Setenv("GPSHOOK_API_KEY", "gps_test_123")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"parse", capFile, "--api", "--base-url", apiSrv.URL, "--format", "geojson"}, strings.NewReader(""), &out, &errBuf, apiSrv.Client()); code != 0 {
		t.Fatalf("parse trailing flags failed code=%d stderr=%s", code, errBuf.String())
	}
	if gotPath != "/v1/decode" || !strings.Contains(gotQuery, "format=geojson") {
		t.Fatalf("expected /v1/decode?format=geojson, got %s?%s", gotPath, gotQuery)
	}

	// 3. Missing file paths must return exit code 2 read error, not packet decode error.
	for _, missing := range []string{"./captures/missing.hex", filepath.Join(tmpDir, "nope.bin"), "captures/missing.txt"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"check", missing}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 2 {
			t.Fatalf("missing file %q returned code=%d, want 2 (stderr=%s)", missing, code, errBuf.String())
		}
	}

	// 4. Oversized file (>2 MiB) must fail cleanly.
	bigFile := filepath.Join(tmpDir, "huge.hex")
	if err := os.WriteFile(bigFile, make([]byte, maxInputBytes+10), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", bigFile}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 2 {
		t.Fatalf("oversized file returned code=%d, want 2", code)
	}

	// 5. Replay validation: --count <= 0 and Luhn mismatch without <nil>.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"replay", "--count", "0", "--target", "127.0.0.1:1"}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 2 {
		t.Fatalf("replay --count 0 returned code=%d, want 2", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"replay", "--imei", "352093089123456", "--target", "127.0.0.1:1"}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code != 2 {
		t.Fatalf("replay bad Luhn returned code=%d, want 2", code)
	}
	if strings.Contains(errBuf.String(), "<nil>") || !strings.Contains(errBuf.String(), "expected 8") {
		t.Fatalf("unexpected Luhn error message: %q", errBuf.String())
	}

	// 6. Queclink replay must fail when server closes without +SACK: reply.
	qlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer qlLn.Close()
	go func() {
		c, aerr := qlLn.Accept()
		if aerr == nil {
			_ = c.Close()
		}
	}()
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"replay", "--proto", "queclink", "--count", "1", "--target", qlLn.Addr().String()}, strings.NewReader(""), &out, &errBuf, http.DefaultClient); code == 0 {
		t.Fatalf("expected queclink replay to fail on immediate EOF, got exit 0")
	}

	// 7. MCP: notification suppression for non-prefixed methods without id, proto schema on check/redact, and -32602 on bad params.
	out.Reset()
	errBuf.Reset()
	mcpLines := strings.Join([]string{
		`{"jsonrpc":"2.0","method":"initialized"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":"not-an-object"}`,
	}, "\n") + "\n"
	if code := run([]string{"mcp"}, strings.NewReader(mcpLines), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("mcp failed code=%d", code)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 MCP responses (notification suppressed), got %d: %q", len(lines), out.String())
	}
	var listResp map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &listResp); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lines[0], `"proto"`) || !strings.Contains(lines[1], `-32602`) {
		t.Fatalf("unexpected MCP responses: line0=%s line1=%s", lines[0], lines[1])
	}
}
