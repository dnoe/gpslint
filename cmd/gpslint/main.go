package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/dnoe/gpslint/pkg/dict"
	"github.com/dnoe/gpslint/pkg/frame"
)

var (
	version = "0.1.0"
	commit  = "dev"
)

const defaultAPIBase = "https://api.gpshook.dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, http.DefaultClient))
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
		fmt.Fprintf(stdout, "gpslint %s (%s)\n", version, commit)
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

func readArgOrFile(args []string, stdin io.Reader) ([]byte, error) {
	if len(args) == 0 || args[0] == "-" {
		return io.ReadAll(io.LimitReader(stdin, 2<<20))
	}
	arg := args[0]
	if info, err := os.Stat(arg); err == nil && !info.IsDir() {
		return os.ReadFile(arg)
	}
	// Treat inline packet string (hex or +RESP:...) directly if not a file path.
	return []byte(arg), nil
}

func cmdDecode(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("decode", flag.ContinueOnError)
	fs.SetOutput(stderr)
	protoFlag := fs.String("proto", "auto", "protocol hint")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readArgOrFile(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	fr, err := frame.DecodeInput(raw, frame.Protocol(*protoFlag))
	if err != nil {
		fmt.Fprintf(stderr, "decode error: %v\n", err)
		return 1
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(fr)
		if !fr.CRCOK {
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
			val := fmt.Sprintf("%d", io.IntVal)
			if io.BytesHex != "" {
				val = "0x" + io.BytesHex
			}
			fmt.Fprintf(stdout, "    io[%d] %-24s = %s\n", io.ID, name, val)
		}
	}
	if !fr.CRCOK {
		return 1
	}
	return 0
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	protoFlag := fs.String("proto", "auto", "protocol hint")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readArgOrFile(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	rep, err := frame.Check(raw, frame.Protocol(*protoFlag))
	if err != nil {
		fmt.Fprintf(stderr, "check error: %v\n", err)
		return 2
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		status := "PASS"
		if !rep.OK {
			status = "FAIL"
		}
		fmt.Fprintf(stdout, "%s  proto=%s  bytes=%d  records=%d  crc_ok=%v  ack=%s\n",
			status, rep.Protocol, rep.ByteLen, rep.RecordCount, rep.CRCOK, firstNonEmpty(rep.AckASCII, rep.AckHex))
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
	if err := fs.Parse(args); err != nil {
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
	if err := fs.Parse(args); err != nil {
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
		_, _ = stdout.Write(append(redacted, '\n'))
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
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if info, err := frame.ValidateIMEI(*imei); err != nil || !info.Valid {
		fmt.Fprintf(stderr, "invalid IMEI %q: %v\n", *imei, err)
		return 2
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

	switch strings.ToLower(*proto) {
	case "teltonika":
		if !*udp {
			hs := make([]byte, 17)
			binary.BigEndian.PutUint16(hs[:2], 15)
			copy(hs[2:], []byte(*imei))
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
			if _, err := conn.Write(pkt); err != nil {
				fmt.Fprintf(stderr, "write packet %d: %v\n", i, err)
				return 2
			}
			var ack [4]byte
			if _, err := io.ReadFull(conn, ack[:]); err != nil {
				fmt.Fprintf(stderr, "read ack %d: %v\n", i, err)
				return 2
			}
			nAck := binary.BigEndian.Uint32(ack[:])
			fmt.Fprintf(stdout, "packet=%d proto=teltonika_codec8e ack_records=%d\n", i+1, nAck)
		}
		return 0

	case "queclink":
		for i := 0; i < *count; i++ {
			ts := time.Now().UTC().Format("20060102150405")
			latStr := frame.FormatE7(374219983 + int64(i)*1200)[:10]
			line := fmt.Sprintf("+RESP:GTFRI,060100,%s,,0,0,1,1,0.9,55.0,90,18.0,-122.084000,%s,%s,0310,0410,1A2B,003C,14281.0,,98,210100,%s,%04X$\r\n",
				*imei, latStr, ts, ts, i+1)
			if _, err := conn.Write([]byte(line)); err != nil {
				fmt.Fprintf(stderr, "write queclink: %v\n", err)
				return 2
			}
			buf := make([]byte, 128)
			n, _ := conn.Read(buf)
			fmt.Fprintf(stdout, "packet=%d proto=queclink_atrack reply=%s\n", i+1, strings.TrimSpace(string(buf[:n])))
		}
		return 0

	default:
		fmt.Fprintf(stderr, "unsupported replay proto %q (use teltonika or queclink)\n", *proto)
		return 2
	}
}

func cmdParseAPI(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("parse", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useAPI := fs.Bool("api", false, "send packet to api.gpshook.dev/v1/decode")
	apiBase := fs.String("base-url", envFirst("GPSHOOK_BASE_URL", "GPSLINT_BASE_URL", defaultAPIBase), "API base URL")
	proto := fs.String("proto", "auto", "protocol hint")
	format := fs.String("format", "canonical", "canonical|geojson")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readArgOrFile(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	if !*useAPI {
		return cmdDecode([]string{"--proto=" + *proto, "--json"}, bytes.NewReader(raw), stdout, stderr)
	}
	apiKey := envFirst("GPSHOOK_API_KEY", "GPSLINT_API_KEY", "")
	if apiKey == "" {
		fmt.Fprintln(stderr, "missing $GPSHOOK_API_KEY for --api")
		return 3
	}
	endpoint := strings.TrimRight(*apiBase, "/") + "/v1/decode?proto=" + *proto + "&format=" + *format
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

func cmdMCP(stdin io.Reader, stdout, _ io.Writer, _ *http.Client) int {
	scanner := bufio.NewScanner(stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	enc := json.NewEncoder(stdout)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      any             `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
			continue
		}
		if req.ID == nil && strings.HasPrefix(req.Method, "notifications/") {
			continue
		}
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			resp["result"] = map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]string{"name": "gpslint", "version": version},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			}
		case "tools/list":
			resp["result"] = map[string]any{
				"tools": []map[string]any{
					{"name": "gpslint_decode", "description": "Decode Teltonika, Queclink, GT06, or CalAmp hex/ASCII packets offline", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"packet": map[string]string{"type": "string"}, "proto": map[string]string{"type": "string"}}, "required": []string{"packet"}}},
					{"name": "gpslint_check", "description": "Verify framing, CRC-16/IBM or CRC-ITU checksums, and IMEI Luhn check digit", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"packet": map[string]string{"type": "string"}}, "required": []string{"packet"}}},
					{"name": "gpslint_explain", "description": "Look up Teltonika AVL IO IDs, Queclink codes, GT06 protocols, or IMEI structure", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"query": map[string]string{"type": "string"}}, "required": []string{"query"}}},
					{"name": "gpslint_redact", "description": "Redact IMEI & coordinates while preserving valid CRC checksums", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"packet": map[string]string{"type": "string"}}, "required": []string{"packet"}}},
				},
			}
		case "tools/call":
			var call struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &call)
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
	return 0
}

func handleMCPTool(name string, args map[string]any) (any, error) {
	str := func(k string) string {
		v, _ := args[k].(string)
		return v
	}
	switch name {
	case "gpslint_decode":
		return frame.DecodeInput([]byte(str("packet")), frame.Protocol(str("proto")))
	case "gpslint_check":
		return frame.Check([]byte(str("packet")), frame.Protocol(str("proto")))
	case "gpslint_explain":
		return dict.Explain(str("query")), nil
	case "gpslint_redact":
		b, err := frame.Redact([]byte(str("packet")), frame.Protocol(str("proto")))
		if err != nil {
			return nil, err
		}
		return map[string]string{"redacted": string(b)}, nil
	default:
		return nil, errors.New("unknown tool: " + name)
	}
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
