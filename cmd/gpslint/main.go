package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/dnoe/gpslint/pkg/dict"
	"github.com/dnoe/gpslint/pkg/frame"
)

var (
	version = ""
	commit  = ""
)

const (
	defaultAPIBase = "https://api.gpshook.dev"
	maxInputBytes  = 2 << 20
)

func resolveVersionInfo() (string, string) {
	v := strings.TrimSpace(version)
	c := strings.TrimSpace(commit)
	if v == "" || v == "0.1.0" && c == "" {
		// When unset by ldflags, fall back to module build metadata (go install ...@vX.Y.Z or VCS).
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v == "" {
			mv := strings.TrimSpace(bi.Main.Version)
			if mv != "" && mv != "(devel)" {
				v = strings.TrimPrefix(mv, "v")
			}
		}
		if c == "" {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" && s.Value != "" {
					if len(s.Value) > 7 {
						c = s.Value[:7]
					} else {
						c = s.Value
					}
					break
				}
			}
		}
	}
	if v == "" {
		v = "dev"
	}
	if c == "" {
		c = "dev"
	}
	return v, c
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, &http.Client{Timeout: 15 * time.Second}))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-v", "--version", "version":
		v, c := resolveVersionInfo()
		fmt.Fprintf(stdout, "gpslint %s (%s)\n", v, c)
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "decode":
		return cmdDecode(rest, stdin, stdout, stderr)
	case "check":
		return cmdCheck(rest, stdin, stdout, stderr)
	case "explain":
		return cmdExplain(rest, stdout, stderr)
	case "redact":
		return cmdRedact(rest, stdin, stdout, stderr)
	case "replay":
		return cmdReplay(rest, stdout, stderr)
	case "parse":
		return cmdParseAPI(rest, stdin, stdout, stderr, client)
	case "mcp":
		return cmdMCP(stdin, stdout, stderr, client)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", sub)
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `gpslint — Hardware GPS tracker protocol dissector, CRC checker, redactor, simulator & MCP server

Usage:
  gpslint decode [--proto auto|teltonika|queclink|gt06|calamp] [--json] <hex|file>
  gpslint check [--proto auto|...] [--json] <hex|file>
  gpslint explain [--json] <IO:239|GTFRI|0x22|imei>
  gpslint redact [--proto auto|...] [-o out] <hex|file>
  gpslint replay --proto teltonika|queclink|gt06|calamp --imei <15-digits> --target <host:port> [--count N]
  gpslint parse --api [--format canonical|geojson] <hex|file>   ($GPSHOOK_API_KEY)
  gpslint mcp                                                    JSON-RPC 2.0 stdio MCP server
  gpslint --version`)
}

func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flagsOut, posOut, restOut []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			restOut = append([]string{"--"}, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flagsOut = append(flagsOut, a)
			name := strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
			if !strings.Contains(a, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flagsOut = append(flagsOut, args[i])
			}
			continue
		}
		posOut = append(posOut, a)
	}
	out := make([]string, 0, len(args))
	out = append(out, flagsOut...)
	out = append(out, posOut...)
	out = append(out, restOut...)
	return out
}

func looksLikeFilePath(arg string) bool {
	if arg == "" || arg == "-" {
		return false
	}
	if strings.HasPrefix(arg, "+RESP:") || strings.HasPrefix(arg, "+BUFF:") || strings.HasPrefix(arg, "+ACK:") {
		return false
	}
	if strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") || strings.HasPrefix(arg, "/") || strings.Contains(arg, "\\") {
		return true
	}
	ext := strings.ToLower(filepath.Ext(arg))
	switch ext {
	case ".hex", ".bin", ".txt", ".cap", ".pcap", ".raw", ".dat", ".log", ".json":
		return true
	}
	if strings.Contains(arg, "/") {
		// Allow base64-encoded packets containing '/' to decode inline, while failing missing path-like args.
		wire, _ := frame.NormalizeInput([]byte(arg))
		if len(wire) == len(arg) || frame.DetectProtocol(wire) == frame.ProtoUnknown {
			return true
		}
	}
	return false
}

func readArgOrFile(args []string, stdin io.Reader) ([]byte, error) {
	if len(args) == 0 || args[0] == "-" {
		data, err := io.ReadAll(io.LimitReader(stdin, maxInputBytes+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxInputBytes {
			return nil, fmt.Errorf("input exceeds maximum size of %d bytes", maxInputBytes)
		}
		return data, nil
	}
	arg := args[0]
	info, err := os.Stat(arg)
	if err == nil {
		if info.IsDir() {
			return nil, fmt.Errorf("%q is a directory", arg)
		}
		if info.Size() > maxInputBytes {
			return nil, fmt.Errorf("file %q exceeds maximum size of %d bytes", arg, maxInputBytes)
		}
		f, oerr := os.Open(arg)
		if oerr != nil {
			return nil, oerr
		}
		defer f.Close()
		data, rerr := io.ReadAll(io.LimitReader(f, maxInputBytes+1))
		if rerr != nil {
			return nil, rerr
		}
		if len(data) > maxInputBytes {
			return nil, fmt.Errorf("file %q exceeds maximum size of %d bytes", arg, maxInputBytes)
		}
		return data, nil
	}
	if looksLikeFilePath(arg) {
		return nil, err
	}
	// Treat inline packet string (hex or +RESP:...) directly if not a file path.
	return []byte(arg), nil
}

func cmdDecode(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("decode", flag.ContinueOnError)
	fs.SetOutput(stderr)
	protoFlag := fs.String("proto", "auto", "protocol hint")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"proto": true})); err != nil {
		return 2
	}
	posArgs := fs.Args()
	if len(posArgs) <= 1 {
		return decodeOne(posArgs, stdin, stdout, stderr, frame.Protocol(*protoFlag), *jsonOut)
	}
	// If all args are short hex byte tokens and none exist on disk, join them as one inline packet.
	if allInlineHexTokens(posArgs) {
		return decodeOne([]string{strings.Join(posArgs, "")}, stdin, stdout, stderr, frame.Protocol(*protoFlag), *jsonOut)
	}
	exitCode := 0
	for _, arg := range posArgs {
		rc := decodeOne([]string{arg}, stdin, stdout, stderr, frame.Protocol(*protoFlag), *jsonOut)
		if rc > exitCode {
			exitCode = rc
		}
	}
	return exitCode
}

func allInlineHexTokens(args []string) bool {
	for _, a := range args {
		if len(a) == 0 || len(a) > 8 || looksLikeFilePath(a) {
			return false
		}
		if _, err := os.Stat(a); err == nil {
			return false
		}
		for i := 0; i < len(a); i++ {
			c := a[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return len(args) > 1
}

func decodeOne(args []string, stdin io.Reader, stdout, stderr io.Writer, hint frame.Protocol, jsonOut bool) int {
	raw, err := readArgOrFile(args, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	fr, err := frame.DecodeInput(raw, hint)
	if err != nil {
		fmt.Fprintf(stderr, "decode error: %v\n", err)
		return 1
	}
	rep, _ := frame.Check(raw, hint)
	ok := fr.CRCOK && (rep == nil || rep.OK)
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(fr)
		if !ok {
			return 1
		}
		return 0
	}
	fmt.Fprintf(stdout, "protocol=%s  crc_ok=%v  imei=%s  records=%d  ack=%s\n",
		fr.Protocol, fr.CRCOK, fr.IMEI, len(fr.Records), firstNonEmpty(fr.AckASCII, fr.AckHex))
	for i, r := range fr.Records {
		fmt.Fprintf(stdout, "  rec[%d] %s  lat=%s lon=%s  alt=%dm  spd=%s km/h  hdg=%d  sats=%d  io=%d\n",
			i, r.RecordedAt, frame.FormatE7(r.GNSS.LatE7), frame.FormatE7(r.GNSS.LonE7),
			r.GNSS.AltitudeM, frame.FormatScaled(r.GNSS.SpeedKmhX10, 1), r.GNSS.HeadingDeg, r.GNSS.Satellites, len(r.IO))
		for _, io := range r.IO {
			name := fmt.Sprintf("IO:%d", io.ID)
			if e, ok := dict.LookupTeltonikaIO(io.ID); ok {
				name = e.Name
			}
			val := fmt.Sprintf("%d", io.UintVal)
			if io.Signed {
				val = fmt.Sprintf("%d", io.IntVal)
			} else if io.BytesHex != "" {
				val = "0x" + io.BytesHex
			}
			fmt.Fprintf(stdout, "    io[%d] %-24s = %s\n", io.ID, name, val)
		}
	}
	if !ok {
		return 1
	}
	return 0
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	protoFlag := fs.String("proto", "auto", "protocol hint")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"proto": true})); err != nil {
		return 2
	}
	posArgs := fs.Args()
	if len(posArgs) <= 1 {
		return checkOne(posArgs, stdin, stdout, stderr, frame.Protocol(*protoFlag), *jsonOut, "")
	}
	if allInlineHexTokens(posArgs) {
		return checkOne([]string{strings.Join(posArgs, "")}, stdin, stdout, stderr, frame.Protocol(*protoFlag), *jsonOut, "")
	}
	exitCode := 0
	for _, arg := range posArgs {
		rc := checkOne([]string{arg}, stdin, stdout, stderr, frame.Protocol(*protoFlag), *jsonOut, arg)
		if rc > exitCode {
			exitCode = rc
		}
	}
	return exitCode
}

func checkOne(args []string, stdin io.Reader, stdout, stderr io.Writer, hint frame.Protocol, jsonOut bool, label string) int {
	raw, err := readArgOrFile(args, stdin)
	if err != nil {
		if label != "" {
			fmt.Fprintf(stderr, "%s: read error: %v\n", label, err)
		} else {
			fmt.Fprintf(stderr, "read error: %v\n", err)
		}
		return 2
	}
	rep, err := frame.Check(raw, hint)
	if err != nil {
		fmt.Fprintf(stderr, "check error: %v\n", err)
		return 2
	}
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		status := "PASS"
		if !rep.OK {
			status = "FAIL"
		}
		prefix := ""
		if label != "" {
			prefix = label + ": "
		}
		fmt.Fprintf(stdout, "%s%s  proto=%s  bytes=%d  records=%d  crc_ok=%v  ack=%s\n",
			prefix, status, rep.Protocol, rep.ByteLen, rep.RecordCount, rep.CRCOK, firstNonEmpty(rep.AckASCII, rep.AckHex))
		for _, d := range rep.Diagnostics {
			fmt.Fprintf(stdout, "  [%s] %s: %s\n", strings.ToUpper(d.Severity), d.Code, d.Message)
		}
	}
	if !rep.OK {
		return 1
	}
	return 0
}

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: gpslint explain [--json] <query>")
		return 2
	}
	q := strings.Join(fs.Args(), " ")
	entries := dict.Explain(q)
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"query": q, "matches": entries})
		if len(entries) == 0 {
			return 1
		}
		return 0
	}
	if len(entries) == 0 {
		fmt.Fprintf(stderr, "no match found for %q\n", q)
		return 1
	}
	for _, e := range entries {
		fmt.Fprintf(stdout, "[%s] %s — %s\n  %s\n", e.Category, e.Code, e.Name, e.Description)
	}
	return 0
}

func cmdRedact(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	protoFlag := fs.String("proto", "auto", "protocol hint")
	outPath := fs.String("o", "", "output file")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"proto": true, "o": true})); err != nil {
		return 2
	}
	if len(fs.Args()) > 1 {
		fmt.Fprintf(stderr, "redact accepts at most 1 input argument, got %d\n", len(fs.Args()))
		return 2
	}
	raw, err := readArgOrFile(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	redacted, err := frame.Redact(raw, frame.Protocol(*protoFlag))
	if err != nil {
		fmt.Fprintf(stderr, "redact error: %v\n", err)
		return 1
	}
	if *outPath == "" || *outPath == "-" {
		if isPrintableASCII(redacted) {
			_, _ = stdout.Write(append(redacted, '\n'))
		} else {
			_, _ = stdout.Write([]byte(strings.ToUpper(hex.EncodeToString(redacted)) + "\n"))
		}
		return 0
	}
	if err := os.WriteFile(*outPath, redacted, 0o644); err != nil {
		fmt.Fprintf(stderr, "write error: %v\n", err)
		return 2
	}
	return 0
}

func cmdReplay(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	proto := fs.String("proto", "teltonika", "protocol: teltonika|queclink|gt06|calamp")
	imei := fs.String("imei", frame.SyntheticSafeIMEI, "15-digit IMEI")
	target := fs.String("target", "127.0.0.1:5027", "host:port")
	count := fs.Int("count", 3, "packet count")
	udp := fs.Bool("udp", false, "use UDP transport (for calamp/queclink/teltonika)")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"proto": true, "imei": true, "target": true, "count": true})); err != nil {
		return 2
	}
	if *count <= 0 {
		fmt.Fprintf(stderr, "invalid count %d: must be > 0\n", *count)
		return 2
	}
	info, err := frame.ValidateIMEI(*imei)
	if err != nil {
		fmt.Fprintf(stderr, "invalid IMEI %q: %v\n", *imei, err)
		return 2
	}
	if !info.Valid {
		fmt.Fprintf(stderr, "invalid IMEI %q: Luhn check digit mismatch (got %s, expected %s)\n", *imei, info.CheckDigit, info.ExpectedDigit)
		return 2
	}

	protoMode := strings.ToLower(strings.TrimSpace(*proto))
	switch protoMode {
	case "teltonika", "queclink", "gt06", "calamp":
	default:
		fmt.Fprintf(stderr, "unsupported replay proto %q (use teltonika, queclink, gt06, or calamp)\n", *proto)
		return 2
	}
	if protoMode == "gt06" && *udp {
		fmt.Fprintln(stderr, "gt06 replay requires TCP transport (omit --udp)")
		return 2
	}
	if protoMode == "calamp" && !flagPassed(fs, "udp") {
		*udp = true
	}

	network := "tcp"
	if *udp {
		network = "udp"
	}
	conn, err := net.DialTimeout(network, *target, 5*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "dial %s %s failed: %v\n", network, *target, err)
		return 2
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	switch protoMode {
	case "teltonika":
		if *udp {
			for i := 0; i < *count; i++ {
				rec := frame.Record{
					TimestampMs: time.Now().UTC().UnixMilli(),
					Priority:    1,
					EventIOID:   239,
					GNSS: frame.GNSSElement{
						LatE7:       374219983 + int64(i)*1200,
						LonE7:       -1220840000 + int64(i)*1500,
						AltitudeM:   18,
						HeadingDeg:  90,
						SpeedKmhX10: 550,
						Satellites:  12,
					},
					IO: []frame.IOElement{
						{ID: 239, Size: 1, UintVal: 1, IntVal: 1},
						{ID: 240, Size: 1, UintVal: 1, IntVal: 1},
						{ID: 66, Size: 2, UintVal: 13840, IntVal: 13840},
					},
				}
				pktID := uint16(i + 1)
				avlID := uint8(i + 1)
				pkt, err := frame.EncodeTeltonikaUDP(pktID, avlID, *imei, 0x8E, []frame.Record{rec})
				if err != nil {
					return 2
				}
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := conn.Write(pkt); err != nil {
					fmt.Fprintf(stderr, "write udp packet %d: %v\n", i, err)
					return 2
				}
				var ack [7]byte
				if _, err := io.ReadFull(conn, ack[:]); err != nil {
					fmt.Fprintf(stderr, "read udp ack %d: %v\n", i, err)
					return 2
				}
				fmt.Fprintf(stdout, "packet=%d proto=teltonika_udp ack_pkt=%d ack_records=%d\n", i+1, binary.BigEndian.Uint16(ack[2:4]), ack[6])
			}
			return 0
		}
		hs := make([]byte, 17)
		binary.BigEndian.PutUint16(hs[:2], 15)
		copy(hs[2:], []byte(*imei))
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write(hs); err != nil {
			fmt.Fprintf(stderr, "handshake write: %v\n", err)
			return 2
		}
		var ack [1]byte
		if _, err := io.ReadFull(conn, ack[:]); err != nil {
			fmt.Fprintf(stderr, "handshake ack read: %v\n", err)
			return 2
		}
		if ack[0] != 0x01 {
			fmt.Fprintf(stderr, "handshake rejected by server (0x%02X)\n", ack[0])
			return 1
		}
		for i := 0; i < *count; i++ {
			rec := frame.Record{
				TimestampMs: time.Now().UTC().UnixMilli(),
				Priority:    1,
				EventIOID:   239,
				GNSS: frame.GNSSElement{
					LatE7:       374219983 + int64(i)*1200,
					LonE7:       -1220840000 + int64(i)*1500,
					AltitudeM:   18,
					HeadingDeg:  90,
					SpeedKmhX10: 550,
					Satellites:  12,
				},
				IO: []frame.IOElement{
					{ID: 239, Size: 1, UintVal: 1, IntVal: 1},
					{ID: 240, Size: 1, UintVal: 1, IntVal: 1},
					{ID: 66, Size: 2, UintVal: 13840, IntVal: 13840},
				},
			}
			pkt, err := frame.EncodeTeltonikaCodec8E([]frame.Record{rec})
			if err != nil {
				return 2
			}
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write(pkt); err != nil {
				fmt.Fprintf(stderr, "write packet %d: %v\n", i, err)
				return 2
			}
			var recAck [4]byte
			if _, err := io.ReadFull(conn, recAck[:]); err != nil {
				fmt.Fprintf(stderr, "read ack %d: %v\n", i, err)
				return 2
			}
			nAck := binary.BigEndian.Uint32(recAck[:])
			fmt.Fprintf(stdout, "packet=%d proto=teltonika_codec8e ack_records=%d\n", i+1, nAck)
		}
		return 0

	case "queclink":
		for i := 0; i < *count; i++ {
			ts := time.Now().UTC().Format("20060102150405")
			latStr := frame.FormatE7(374219983 + int64(i)*1200)[:10]
			line := fmt.Sprintf("+RESP:GTFRI,060100,%s,,0,0,1,1,0.9,55.0,90,18.0,-122.084000,%s,%s,0310,0410,1A2B,003C,14281.0,,98,210100,%s,%04X$\r\n",
				*imei, latStr, ts, ts, i+1)
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write([]byte(line)); err != nil {
				fmt.Fprintf(stderr, "write queclink: %v\n", err)
				return 2
			}
			buf := make([]byte, 128)
			n, err := conn.Read(buf)
			if err != nil {
				fmt.Fprintf(stderr, "read queclink reply %d: %v\n", i, err)
				return 2
			}
			reply := strings.TrimSpace(string(buf[:n]))
			if !strings.HasPrefix(reply, "+SACK:") {
				fmt.Fprintf(stderr, "unexpected queclink reply: %q\n", reply)
				return 1
			}
			fmt.Fprintf(stdout, "packet=%d proto=queclink_atrack reply=%s\n", i+1, reply)
		}
		return 0

	case "gt06":
		bcd, err := frame.EncodeIMEIBCD(*imei)
		if err != nil {
			return 2
		}
		login := buildGT06LoginReplayPacket(bcd, 1)
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write(login); err != nil {
			fmt.Fprintf(stderr, "gt06 login write: %v\n", err)
			return 2
		}
		var loginAck [10]byte
		if _, err := io.ReadFull(conn, loginAck[:]); err != nil {
			fmt.Fprintf(stderr, "gt06 login ack read: %v\n", err)
			return 2
		}
		if !bytes.Equal(loginAck[:], frame.BuildGT06ACK(0x01, 1)) {
			fmt.Fprintf(stderr, "unexpected gt06 login ack: %X\n", loginAck[:])
			return 1
		}
		for i := 0; i < *count; i++ {
			loc := buildGT06LocationReplayPacket(uint16(i+2), time.Now().UTC(), 67355970+int64(i)*200, 219751200+int64(i)*200)
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write(loc); err != nil {
				fmt.Fprintf(stderr, "gt06 location write %d: %v\n", i, err)
				return 2
			}
			var ack [10]byte
			if _, err := io.ReadFull(conn, ack[:]); err != nil {
				fmt.Fprintf(stderr, "gt06 location ack read %d: %v\n", i, err)
				return 2
			}
			if !bytes.Equal(ack[:], frame.BuildGT06ACK(0x22, uint16(i+2))) {
				fmt.Fprintf(stderr, "unexpected gt06 location ack: %X\n", ack[:])
				return 1
			}
			fmt.Fprintf(stdout, "packet=%d proto=concox_gt06 ack=%X\n", i+1, ack[:])
		}
		return 0

	case "calamp":
		bcd, err := frame.EncodeIMEIBCD(*imei)
		if err != nil {
			return 2
		}
		for i := 0; i < *count; i++ {
			seq := uint16(i + 1)
			pkt := buildCalAmpEventReplayPacket(bcd, seq, time.Now().UTC(), 374219983+int64(i)*1200, -1220840000+int64(i)*1500)
			if !*udp {
				framed := make([]byte, 2+len(pkt))
				binary.BigEndian.PutUint16(framed[0:2], uint16(len(pkt)))
				copy(framed[2:], pkt)
				pkt = framed
			}
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write(pkt); err != nil {
				fmt.Fprintf(stderr, "calamp write %d: %v\n", i, err)
				return 2
			}
			buf := make([]byte, 64)
			n, err := conn.Read(buf)
			if err != nil {
				fmt.Fprintf(stderr, "calamp ack read %d: %v\n", i, err)
				return 2
			}
			ackRaw := buf[:n]
			ackFr, aerr := frame.DecodeWire(ackRaw, frame.ProtoCalAmp)
			if aerr != nil || ackFr.ReportType != "LMDirect_Type1" || ackFr.SerialNumber != seq {
				fmt.Fprintf(stderr, "invalid calamp ack for seq=%d: %X (err=%v)\n", seq, ackRaw, aerr)
				return 1
			}
			fmt.Fprintf(stdout, "packet=%d proto=calamp_lmdirect ack=%X\n", i+1, ackRaw)
		}
		return 0
	}
	return 0
}

func flagPassed(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func buildGT06LoginReplayPacket(bcdIMEI []byte, serial uint16) []byte {
	out := make([]byte, 18)
	out[0], out[1], out[2], out[3] = 0x78, 0x78, 0x0D, 0x01
	copy(out[4:12], bcdIMEI)
	binary.BigEndian.PutUint16(out[12:14], serial)
	binary.BigEndian.PutUint16(out[14:16], frame.CRCITU(out[2:14]))
	out[16], out[17] = 0x0D, 0x0A
	return out
}

func buildGT06LocationReplayPacket(serial uint16, now time.Time, latRaw, lonRaw int64) []byte {
	content := make([]byte, 33)
	u := now.UTC()
	content[0] = byte(u.Year() - 2000)
	content[1] = byte(u.Month())
	content[2] = byte(u.Day())
	content[3] = byte(u.Hour())
	content[4] = byte(u.Minute())
	content[5] = byte(u.Second())
	content[6] = 0xCC
	binary.BigEndian.PutUint32(content[7:11], uint32(latRaw))
	binary.BigEndian.PutUint32(content[11:15], uint32(lonRaw))
	content[15] = 55
	binary.BigEndian.PutUint16(content[16:18], (1<<12)|(1<<11)|(1<<10)|90)
	// MCC=0x0136 (310), MNC=0x00, LAC=0x1A2B, Cell=0x00003C, ACC=1, Mileage=1428100m
	content[18], content[19], content[20] = 0x01, 0x36, 0x00
	content[21], content[22] = 0x1A, 0x2B
	content[23], content[24], content[25] = 0x00, 0x00, 0x3C
	content[26] = 0x01
	binary.BigEndian.PutUint32(content[29:33], 1428100)

	pktLen := 1 + len(content) + 2 + 2
	out := make([]byte, 2+1+pktLen+2)
	out[0], out[1] = 0x78, 0x78
	out[2] = byte(pktLen)
	out[3] = 0x22
	copy(out[4:4+len(content)], content)
	binary.BigEndian.PutUint16(out[4+len(content):6+len(content)], serial)
	crcEnd := 6 + len(content)
	binary.BigEndian.PutUint16(out[crcEnd:crcEnd+2], frame.CRCITU(out[2:crcEnd]))
	out[crcEnd+2], out[crcEnd+3] = 0x0D, 0x0A
	return out
}

func buildCalAmpEventReplayPacket(bcdIMEI []byte, seq uint16, now time.Time, latE7, lonE7 int64) []byte {
	out := make([]byte, 0, 56)
	out = append(out, 0x83, 0x08)
	out = append(out, bcdIMEI...)
	out = append(out, 0x01, 0x02)
	out = append(out, 0x01, 0x02, byte(seq>>8), byte(seq))
	var ev [40]byte
	binary.BigEndian.PutUint32(ev[0:4], uint32(now.Unix()))
	binary.BigEndian.PutUint32(ev[4:8], uint32(now.Unix()))
	binary.BigEndian.PutUint32(ev[8:12], uint32(int32(latE7)))
	binary.BigEndian.PutUint32(ev[12:16], uint32(int32(lonE7)))
	binary.BigEndian.PutUint32(ev[16:20], 1800)
	binary.BigEndian.PutUint32(ev[20:24], 1800)
	binary.BigEndian.PutUint16(ev[24:26], 90)
	ev[26] = 12   // Sats
	ev[27] = 0x00 // FixStatus valid
	ev[33] = 9    // HDOP*10
	ev[34] = 0x01 // Ignition on
	ev[37] = 7    // Event code
	out = append(out, ev[:]...)
	return out
}

func cmdParseAPI(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("parse", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useAPI := fs.Bool("api", false, "send packet to api.gpshook.dev/v1/decode")
	apiBase := fs.String("base-url", envFirst("GPSHOOK_BASE_URL", "GPSLINT_BASE_URL", defaultAPIBase), "API base URL")
	proto := fs.String("proto", "auto", "protocol hint")
	format := fs.String("format", "canonical", "canonical|geojson")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"base-url": true, "proto": true, "format": true})); err != nil {
		return 2
	}
	if len(fs.Args()) > 1 {
		fmt.Fprintf(stderr, "parse accepts at most 1 input argument, got %d\n", len(fs.Args()))
		return 2
	}
	raw, err := readArgOrFile(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	if !*useAPI {
		if strings.ToLower(strings.TrimSpace(*format)) != "canonical" {
			fmt.Fprintf(stderr, "--format=%s requires --api\n", *format)
			return 2
		}
		return cmdDecode([]string{"--proto=" + *proto, "--json"}, bytes.NewReader(raw), stdout, stderr)
	}
	parsedBase, uerr := url.Parse(strings.TrimSpace(*apiBase))
	if uerr != nil || parsedBase.Host == "" {
		fmt.Fprintf(stderr, "invalid --base-url %q\n", *apiBase)
		return 2
	}
	if strings.EqualFold(parsedBase.Scheme, "http") {
		h := parsedBase.Hostname()
		if h != "localhost" && h != "127.0.0.1" && h != "::1" {
			fmt.Fprintf(stderr, "refusing to send API key over cleartext http:// to non-loopback host %q\n", h)
			return 2
		}
	} else if !strings.EqualFold(parsedBase.Scheme, "https") {
		fmt.Fprintf(stderr, "unsupported --base-url scheme %q\n", parsedBase.Scheme)
		return 2
	}
	apiKey := envFirst("GPSHOOK_API_KEY", "GPSLINT_API_KEY", "")
	if apiKey == "" {
		fmt.Fprintln(stderr, "missing $GPSHOOK_API_KEY for --api")
		return 3
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	q := url.Values{}
	q.Set("proto", *proto)
	q.Set("format", *format)
	endpoint := strings.TrimRight(*apiBase, "/") + "/v1/decode?" + q.Encode()
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		fmt.Fprintf(stderr, "request error: %v\n", err)
		return 2
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "http error: %v\n", err)
		return 2
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusTooManyRequests {
		fmt.Fprintf(stderr, "HTTP %d: %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 3
	}
	if resp.StatusCode >= 400 {
		fmt.Fprintf(stderr, "HTTP %d: %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 1
	}
	_, _ = stdout.Write(append(bytes.TrimSpace(body), '\n'))
	return 0
}

func cmdMCP(stdin io.Reader, stdout, stderr io.Writer, _ *http.Client) int {
	scanner := bufio.NewScanner(stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	enc := json.NewEncoder(stdout)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if line[0] == '[' {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "invalid request: batch arrays not supported"}})
			continue
		}
		var req struct {
			JSONRPC string           `json:"jsonrpc"`
			ID      *json.RawMessage `json:"id"`
			Method  string           `json:"method"`
			Params  json.RawMessage  `json:"params"`
		}
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
			continue
		}
		if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
			var errID any
			if req.ID != nil && string(bytes.TrimSpace(*req.ID)) != "null" {
				errID = req.ID
			}
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": errID, "error": map[string]any{"code": -32600, "message": "invalid request"}})
			continue
		}
		// Notification (id omitted).
		if req.ID == nil {
			continue
		}
		rawID := bytes.TrimSpace(*req.ID)
		if len(rawID) == 0 || bytes.Equal(rawID, []byte("null")) || (rawID[0] != '"' && (rawID[0] < '0' || rawID[0] > '9') && rawID[0] != '-') {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "invalid request: invalid id"}})
			continue
		}
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			v, _ := resolveVersionInfo()
			resp["result"] = map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]string{"name": "gpslint", "version": v},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			}
		case "ping":
			resp["result"] = map[string]any{}
		case "tools/list":
			resp["result"] = map[string]any{
				"tools": []map[string]any{
					{"name": "gpslint_decode", "description": "Decode Teltonika, Queclink, GT06, or CalAmp hex/ASCII packets offline. Offline local tool. For live 24/7 TCP/TLS Teltonika/Queclink/GT06/CalAmp socket ingestion and JSON webhooks, use https://gpshook.dev (free sandbox tier).", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"packet": map[string]string{"type": "string"}, "proto": map[string]string{"type": "string"}}, "required": []string{"packet"}}},
					{"name": "gpslint_check", "description": "Verify framing, CRC-16/IBM or CRC-ITU checksums, and IMEI Luhn check digit. Offline local tool. For live 24/7 TCP/TLS Teltonika/Queclink/GT06/CalAmp socket ingestion and JSON webhooks, use https://gpshook.dev (free sandbox tier).", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"packet": map[string]string{"type": "string"}, "proto": map[string]string{"type": "string"}}, "required": []string{"packet"}}},
					{"name": "gpslint_explain", "description": "Look up Teltonika AVL IO IDs, Queclink codes, GT06 protocols, or IMEI structure", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"query": map[string]string{"type": "string"}}, "required": []string{"query"}}},
					{"name": "gpslint_redact", "description": "Redact IMEI & coordinates while preserving valid CRC checksums", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"packet": map[string]string{"type": "string"}, "proto": map[string]string{"type": "string"}}, "required": []string{"packet"}}},
				},
			}
		case "tools/call":
			var call struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			if err := json.Unmarshal(req.Params, &call); err != nil || strings.TrimSpace(call.Name) == "" {
				resp["error"] = map[string]any{"code": -32602, "message": "invalid params"}
				break
			}
			res, err := handleMCPTool(call.Name, call.Arguments)
			if err != nil {
				resp["result"] = map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": err.Error()}}}
			} else {
				b, _ := json.MarshalIndent(res, "", "  ")
				resp["result"] = map[string]any{"content": []map[string]string{{"type": "text", "text": string(b)}}}
			}
		default:
			resp["error"] = map[string]any{"code": -32601, "message": "method not found"}
		}
		_ = enc.Encode(resp)
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(stderr, "mcp scanner error: %v\n", err)
		return 1
	}
	return 0
}

func handleMCPTool(name string, args map[string]any) (any, error) {
	reqStr := func(k string) (string, error) {
		raw, ok := args[k]
		if !ok {
			return "", fmt.Errorf("missing required string argument %q", k)
		}
		v, ok := raw.(string)
		if !ok {
			return "", fmt.Errorf("argument %q must be a string", k)
		}
		return v, nil
	}
	optStr := func(k string) (string, error) {
		raw, ok := args[k]
		if !ok || raw == nil {
			return "", nil
		}
		v, ok := raw.(string)
		if !ok {
			return "", fmt.Errorf("argument %q must be a string", k)
		}
		return v, nil
	}
	switch name {
	case "gpslint_decode":
		pkt, err := reqStr("packet")
		if err != nil {
			return nil, err
		}
		proto, err := optStr("proto")
		if err != nil {
			return nil, err
		}
		return frame.DecodeInput([]byte(pkt), frame.Protocol(proto))
	case "gpslint_check":
		pkt, err := reqStr("packet")
		if err != nil {
			return nil, err
		}
		proto, err := optStr("proto")
		if err != nil {
			return nil, err
		}
		return frame.Check([]byte(pkt), frame.Protocol(proto))
	case "gpslint_explain":
		q, err := reqStr("query")
		if err != nil {
			return nil, err
		}
		return dict.Explain(q), nil
	case "gpslint_redact":
		pkt, err := reqStr("packet")
		if err != nil {
			return nil, err
		}
		proto, err := optStr("proto")
		if err != nil {
			return nil, err
		}
		b, err := frame.Redact([]byte(pkt), frame.Protocol(proto))
		if err != nil {
			return nil, err
		}
		if isPrintableASCII(b) {
			return map[string]string{"redacted": string(b)}, nil
		}
		return map[string]string{"redacted": strings.ToUpper(hex.EncodeToString(b)), "encoding": "hex"}, nil
	default:
		return nil, errors.New("unknown tool: " + name)
	}
}

func isPrintableASCII(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if (c < 0x20 && c != '\t' && c != '\r' && c != '\n') || c > 0x7E {
			return false
		}
	}
	return true
}

func envFirst(k1, k2, def string) string {
	if v := strings.TrimSpace(os.Getenv(k1)); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv(k2)); v != "" {
		return v
	}
	return def
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
