package main

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/http"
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
