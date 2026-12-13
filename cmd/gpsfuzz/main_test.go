package main

import (
	"bytes"
	"encoding/json"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGPSFuzzOfflineAndSockets(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"--proto", "all", "--iterations", "600", "--seed", "77", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("gpsfuzz offline failed code=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var rep report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v (%s)", err, out.String())
	}
	if rep.Iterations != 600 || rep.Failures != 0 || rep.CheckOK < 50 || rep.RedactedOK != rep.CheckOK {
		t.Fatalf("unexpected fuzz report: %+v", rep)
	}

	// Spin up local TCP + UDP blackhole sockets and verify --tcp-target / --udp-target fuzzing.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var tcpConns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tcpConns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
			}(c)
		}
	}()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			_, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
		}
	}()

	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"--proto", "all",
		"--iterations", "100",
		"--seed", "9",
		"--tcp-target", ln.Addr().String(),
		"--udp-target", pc.LocalAddr().String(),
	}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "tcp_sent=10 udp_sent=10 failures=0") {
		t.Fatalf("socket fuzz failed code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if tcpConns.Load() == 0 {
		t.Fatalf("expected TCP fuzz connections on loopback listener")
	}
}
