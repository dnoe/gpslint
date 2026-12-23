package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckMultipleFilesAggregatesExitCode(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.hex")
	bad := filepath.Join(dir, "bad.hex")
	if err := os.WriteFile(good, []byte("+RESP:GTHBD,060100,350000000000006,gv300,20261209120000,0001$\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("DEAD\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	rc := cmdCheck([]string{good, bad}, strings.NewReader(""), &out, &errBuf)
	if rc == 0 {
		t.Fatalf("expected non-zero exit when second file is bad; stdout=%s stderr=%s", out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "PASS") || !strings.Contains(out.String(), "FAIL") {
		t.Fatalf("expected both files checked, got stdout=%s", out.String())
	}
}

func TestMCPHandlesPingInvalidEnvelopeAndNonStringArgs(t *testing.T) {
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`[{"jsonrpc":"2.0","id":2,"method":"ping"}]`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gpslint_explain","arguments":{"query":239}}}`,
	}, "\n") + "\n"
	var out, errBuf bytes.Buffer
	rc := cmdMCP(strings.NewReader(in), &out, &errBuf, nil)
	if rc != 0 {
		t.Fatalf("cmdMCP rc=%d stderr=%s", rc, errBuf.String())
	}
	s := out.String()
	if !strings.Contains(s, `"result":{}`) {
		t.Fatalf("expected ping result:{}, got %s", s)
	}
	if !strings.Contains(s, `"-32600"`[:5]) && !strings.Contains(s, `-32600`) {
		t.Fatalf("expected -32600 for batch/null id, got %s", s)
	}
	if !strings.Contains(s, `"isError":true`) {
		t.Fatalf("expected isError:true for non-string query arg, got %s", s)
	}
}

func TestParseRejectsCleartextHTTPAndGeoJSONWithoutAPI(t *testing.T) {
	var out, errBuf bytes.Buffer
	if rc := cmdParseAPI([]string{"--format", "geojson", "+RESP:GTHBD,060100,350000000000006,gv300,20261209120000,0001$"}, strings.NewReader(""), &out, &errBuf, nil); rc != 2 {
		t.Fatalf("expected rc=2 for --format geojson without --api, got %d", rc)
	}
	t.Setenv("GPSHOOK_API_KEY", "gps_live_testkey")
	errBuf.Reset()
	if rc := cmdParseAPI([]string{"--api", "--base-url", "http://example.com", "+RESP:GTHBD,060100,350000000000006,gv300,20261209120000,0001$"}, strings.NewReader(""), &out, &errBuf, nil); rc != 2 {
		t.Fatalf("expected rc=2 for cleartext non-loopback http://, got %d", rc)
	}
}
