package main

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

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
}
