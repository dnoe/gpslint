package main

import (
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dnoe/gpslint/pkg/frame"
	"github.com/dnoe/gpslint/pkg/fuzzgen"
)

type report struct {
	Seed           int64    `json:"seed"`
	Proto          string   `json:"proto"`
	Iterations     int      `json:"iterations"`
	ValidGenerated int      `json:"valid_generated"`
	Mutated        int      `json:"mutated"`
	CheckOK        int      `json:"check_ok"`
	RedactedOK     int      `json:"redacted_ok"`
	TCPSent        int      `json:"tcp_sent"`
	UDPSent        int      `json:"udp_sent"`
	Failures       int      `json:"failures"`
	DurationMs     int64    `json:"duration_ms"`
	Errors         []string `json:"errors,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gpsfuzz", flag.ContinueOnError)
	fs.SetOutput(stderr)
	proto := fs.String("proto", "all", "protocol target: all|teltonika|queclink|gt06|calamp")
	iterations := fs.Int("iterations", 5000, "fuzz iterations (0 = run until --duration)")
	duration := fs.Duration("duration", 0, "optional wall-clock fuzz budget (e.g. 5s)")
	seed := fs.Int64("seed", 1, "PRNG seed (0 = random seed)")
	maxSize := fs.Int("max-size", 4096, "max mutated payload byte length")
	tcpTarget := fs.String("tcp-target", "", "optional TCP host:port to fuzz with fragmented/coalesced frames")
	udpTarget := fs.String("udp-target", "", "optional UDP host:port to fuzz with datagrams")
	crashDir := fs.String("crash-dir", "", "directory to write reproducible crash artifacts")
	jsonOut := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	switch strings.ToLower(strings.TrimSpace(*proto)) {
	case "all", "teltonika", "queclink", "gt06", "calamp":
	default:
		fmt.Fprintf(stderr, "unsupported --proto %q (use all, teltonika, queclink, gt06, or calamp)\n", *proto)
		return 2
	}

	s := *seed
	var seedBytes [32]byte
	if s == 0 {
		s = time.Now().UTC().UnixNano()
		_, _ = crand.Read(seedBytes[:])
	} else {
		for i := 0; i < 8; i++ {
			seedBytes[i] = byte(uint64(s) >> (8 * i))
			seedBytes[i+8] = byte((uint64(s) ^ 0x9E3779B97F4A7C15) >> (8 * i))
		}
	}
	rng := rand.New(rand.NewChaCha8(seedBytes))

	start := time.Now()
	var deadline time.Time
	if *duration > 0 {
		deadline = start.Add(*duration)
	}
	maxIter := *iterations
	if maxIter <= 0 && deadline.IsZero() {
		maxIter = 5000
	}

	rep := report{
		Seed:  s,
		Proto: *proto,
	}

	var corpus [][]byte
	var corpusIMEIs []string
	seenIMEI := make(map[string]struct{})
	for i := 0; ; i++ {
		if maxIter > 0 && i >= maxIter {
			break
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			break
		}
		rep.Iterations++

		var sample []byte
		var hint frame.Protocol
		var origIMEI string
		isValidSeed := i%5 == 0 || len(corpus) == 0
		if isValidSeed {
			gen := fuzzgen.GenerateValid(rng, *proto)
			sample = gen.Wire
			hint = gen.Hint
			origIMEI = gen.OrigIMEI
			rep.ValidGenerated++
			if gen.OrigIMEI != "" && gen.OrigIMEI != frame.SyntheticSafeIMEI {
				if _, exists := seenIMEI[gen.OrigIMEI]; !exists && len(corpusIMEIs) < 256 {
					seenIMEI[gen.OrigIMEI] = struct{}{}
					corpusIMEIs = append(corpusIMEIs, gen.OrigIMEI)
				}
			}
			if len(corpus) < 256 {
				corpus = append(corpus, append([]byte(nil), sample...))
			} else {
				corpus[rng.IntN(len(corpus))] = append([]byte(nil), sample...)
			}
		} else {
			base := corpus[rng.IntN(len(corpus))]
			sample = fuzzgen.Mutate(rng, base, *maxSize)
			rep.Mutated++
		}

		// Fuzz both auto-detect and explicit hint on valid seeds.
		checkHint := frame.Protocol("")
		if isValidSeed && rng.IntN(2) == 0 {
			checkHint = hint
		}
		var checkIMEIs []string
		if isValidSeed && origIMEI != "" {
			checkIMEIs = []string{origIMEI}
		} else if len(corpusIMEIs) > 0 {
			checkIMEIs = corpusIMEIs
		}
		chkOK, redOK, err := fuzzgen.CheckInvariantsWithIMEIs(sample, checkHint, checkIMEIs)
		if chkOK {
			rep.CheckOK++
		}
		if redOK {
			rep.RedactedOK++
		}
		if err != nil {
			rep.Failures++
			msg := fmt.Sprintf("iter=%d err=%v", i, err)
			if len(rep.Errors) < 20 {
				rep.Errors = append(rep.Errors, msg)
			}
			saveCrash(*crashDir, s, i, sample, err)
		}

		// Decouple socket fuzz cadence (every 7th) from valid seed generation (every 5th)
		// so both valid and mutated frames are exercised against live TCP/UDP targets.
		if *tcpTarget != "" && i%7 == 0 {
			if terr := fuzzTCPSocket(rng, *tcpTarget, sample); terr != nil {
				rep.Failures++
				if len(rep.Errors) < 20 {
					rep.Errors = append(rep.Errors, fmt.Sprintf("iter=%d tcp=%v", i, terr))
				}
			} else {
				rep.TCPSent++
			}
		}
		if *udpTarget != "" && i%7 == 0 {
			if uerr := fuzzUDPSocket(*udpTarget, sample); uerr != nil {
				rep.Failures++
				if len(rep.Errors) < 20 {
					rep.Errors = append(rep.Errors, fmt.Sprintf("iter=%d udp=%v", i, uerr))
				}
			} else {
				rep.UDPSent++
			}
		}
	}

	rep.DurationMs = time.Since(start).Milliseconds()

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Fprintf(stdout, "gpsfuzz seed=%d proto=%s iterations=%d valid=%d mutated=%d check_ok=%d redacted_ok=%d tcp_sent=%d udp_sent=%d failures=%d duration_ms=%d\n",
			rep.Seed, rep.Proto, rep.Iterations, rep.ValidGenerated, rep.Mutated, rep.CheckOK, rep.RedactedOK, rep.TCPSent, rep.UDPSent, rep.Failures, rep.DurationMs)
		for _, e := range rep.Errors {
			fmt.Fprintln(stderr, "FAIL:", e)
		}
	}
	if rep.Failures > 0 {
		return 1
	}
	return 0
}

func fuzzTCPSocket(rng *rand.Rand, target string, payload []byte) error {
	conn, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	for pos := 0; pos < len(payload); {
		chunk := 1 + rng.IntN(32)
		if pos+chunk > len(payload) {
			chunk = len(payload) - pos
		}
		if _, err := conn.Write(payload[pos : pos+chunk]); err != nil {
			break // Peer rejecting malformed traffic by closing socket is expected
		}
		pos += chunk
	}
	buf := make([]byte, 128)
	_, _ = conn.Read(buf)
	return nil
}

func fuzzUDPSocket(target string, payload []byte) error {
	conn, err := net.DialTimeout("udp", target, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
	_, err = conn.Write(payload)
	if err != nil {
		return err
	}
	return nil
}

func saveCrash(dir string, seed int64, iter int, sample []byte, err error) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	_ = os.MkdirAll(dir, 0o755)
	name := fmt.Sprintf("crash-seed%d-iter%d", seed, iter)
	_ = os.WriteFile(filepath.Join(dir, name+".hex"), []byte(strings.ToUpper(hex.EncodeToString(sample))), 0o644)
	meta, _ := json.MarshalIndent(map[string]any{
		"seed":  seed,
		"iter":  iter,
		"error": err.Error(),
		"bytes": len(sample),
	}, "", "  ")
	_ = os.WriteFile(filepath.Join(dir, name+".json"), meta, 0o644)
}
