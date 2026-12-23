package fuzzgen

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/dnoe/gpslint/pkg/frame"
)

var validIMEIs = []string{
	"352093089123458",
	"861234567890127",
	"358888050123450",
	"013950001234567",
	"350000000000006",
}

// GeneratedSample contains a generated/mutated packet plus expected protocol metadata.
type GeneratedSample struct {
	Wire     []byte
	Hint     frame.Protocol
	OrigIMEI string
	Kind     string // "teltonika", "queclink", "gt06", "calamp"
}

func randomValidIMEI(rng *rand.Rand) string {
	return validIMEIs[rng.IntN(len(validIMEIs))]
}

func randomRecords(rng *rand.Rand, minN, maxN int, allowNX bool) []frame.Record {
	n := minN
	if maxN > minN {
		n += rng.IntN(maxN - minN + 1)
	}
	baseTs := int64(1796847300000) + int64(rng.IntN(86400))*1000
	recs := make([]frame.Record, 0, n)
	for i := 0; i < n; i++ {
		lat := int64(rng.IntN(170_0000000)) - 85_0000000
		lon := int64(rng.IntN(350_0000000)) - 175_0000000
		if rng.IntN(10) == 0 {
			lat, lon = 0, 0
		}
		ios := []frame.IOElement{
			{ID: 239, Size: 1, UintVal: uint64(rng.IntN(2))},
			{ID: 240, Size: 1, UintVal: uint64(rng.IntN(2))},
			{ID: 81, Size: 1, UintVal: uint64(128 + rng.IntN(120))}, // MSB=1 unsigned speed
			{ID: 66, Size: 2, UintVal: uint64(11000 + rng.IntN(4000))},
			{ID: 205, Size: 2, UintVal: uint64(35000 + rng.IntN(25000))}, // MSB=1 unsigned Cell ID
			{ID: 25, Size: 2, Signed: true, IntVal: int64(rng.IntN(6000) - 3000)},
			{ID: 16, Size: 4, UintVal: uint64(100000 + rng.IntN(5000000))},
			{ID: 78, Size: 8, UintVal: uint64(0x1122334455667788) ^ rng.Uint64()},
		}
		if allowNX && rng.IntN(2) == 0 {
			ios = append(ios,
				frame.IOElement{ID: 256, Size: 17, BytesHex: "314847434D383236333341303034333532"},
				frame.IOElement{ID: 385, Size: 8, BytesHex: "1122334455667788"},
			)
		}
		recs = append(recs, frame.Record{
			TimestampMs:  baseTs + int64(i)*1000,
			Priority:     uint8(rng.IntN(3)),
			EventIOID:    239,
			GenerationID: uint8(rng.IntN(4)),
			GNSS: frame.GNSSElement{
				LatE7:       lat,
				LonE7:       lon,
				AltitudeM:   int32(rng.IntN(3000) - 200),
				HeadingDeg:  uint16(rng.IntN(360)),
				SpeedKmhX10: int64(rng.IntN(1600)),
				Satellites:  uint8(rng.IntN(18)),
			},
			IO: ios,
		})
	}
	return recs
}

// GenerateValid produces a random valid protocol frame for proto ("all"|"teltonika"|"queclink"|"gt06"|"calamp").
func GenerateValid(rng *rand.Rand, proto string) GeneratedSample {
	target := strings.ToLower(strings.TrimSpace(proto))
	if target == "" || target == "all" {
		choices := []string{"teltonika", "queclink", "gt06", "calamp"}
		target = choices[rng.IntN(len(choices))]
	}
	imei := randomValidIMEI(rng)

	switch target {
	case "teltonika":
		switch rng.IntN(6) {
		case 0: // TCP handshake
			pkt := make([]byte, 17)
			binary.BigEndian.PutUint16(pkt[0:2], 15)
			copy(pkt[2:], []byte(imei))
			return GeneratedSample{Wire: pkt, Hint: frame.ProtoTeltonikaCodec8E, OrigIMEI: imei, Kind: "teltonika"}
		case 1: // Codec 8 TCP
			wire, _ := frame.EncodeTeltonikaCodec8(randomRecords(rng, 1, 4, false))
			return GeneratedSample{Wire: wire, Hint: frame.ProtoTeltonikaCodec8, Kind: "teltonika"}
		case 2: // Codec 8E TCP
			wire, _ := frame.EncodeTeltonikaCodec8E(randomRecords(rng, 1, 5, true))
			return GeneratedSample{Wire: wire, Hint: frame.ProtoTeltonikaCodec8E, Kind: "teltonika"}
		case 3: // Codec 16 TCP
			wire, _ := frame.EncodeTeltonikaCodec16(randomRecords(rng, 1, 3, false))
			return GeneratedSample{Wire: wire, Hint: frame.ProtoTeltonikaCodec16, Kind: "teltonika"}
		case 4: // Codec 12 request/response
			tb := byte(0x05)
			if rng.IntN(2) == 0 {
				tb = 0x06
			}
			return GeneratedSample{Wire: frame.BuildTeltonikaCodec12Frame(tb, "getinfo"), Hint: frame.ProtoTeltonikaCodec12, Kind: "teltonika"}
		default: // Teltonika UDP
			codecs := []byte{0x08, 0x8E, 0x10}
			c := codecs[rng.IntN(len(codecs))]
			wire, _ := frame.EncodeTeltonikaUDP(uint16(rng.IntN(65535)), uint8(rng.IntN(255)), imei, c, randomRecords(rng, 1, 3, c == 0x8E))
			return GeneratedSample{Wire: wire, Hint: frame.ProtoTeltonikaCodec8E, OrigIMEI: imei, Kind: "teltonika"}
		}

	case "queclink":
		switch rng.IntN(5) {
		case 0: // +ACK:GTHBD heartbeat
			pkt := fmt.Sprintf("+ACK:GTHBD,060100,%s,,20261209201502,%04X$", imei, rng.IntN(0xFFFF))
			return GeneratedSample{Wire: []byte(pkt), Hint: frame.ProtoQueclink, OrigIMEI: imei, Kind: "queclink"}
		case 1: // Indoor no-fix GTFRI
			pkt := fmt.Sprintf("+RESP:GTFRI,060100,%s,,0,0,1,1,0,0.0,0,0.0,,,,0310,0410,1A2B,003C,00,14281.0,,85,21,20261209201502,%04X$", imei, rng.IntN(0xFFFF))
			return GeneratedSample{Wire: []byte(pkt), Hint: frame.ProtoQueclink, OrigIMEI: imei, Kind: "queclink"}
		case 2: // Multi-fix GTFRI (2..4)
			fixes := 2 + rng.IntN(3)
			var b strings.Builder
			fmt.Fprintf(&b, "+RESP:GTFRI,060100,%s,,0,0,1,%d", imei, fixes)
			for i := 0; i < fixes; i++ {
				lat := frame.FormatE7(int64(rng.IntN(160_0000000)) - 80_0000000)
				lon := frame.FormatE7(int64(rng.IntN(340_0000000)) - 170_0000000)
				fmt.Fprintf(&b, ",0.9,55.0,90,18.0,%s,%s,202612092015%02d,0310,0410,1A2B,003C,00", lon[:len(lon)-1], lat[:len(lat)-1], i)
			}
			fmt.Fprintf(&b, ",14281.0,,98,210100,20261209201559,%04X$", rng.IntN(0xFFFF))
			return GeneratedSample{Wire: []byte(b.String()), Hint: frame.ProtoQueclink, OrigIMEI: imei, Kind: "queclink"}
		case 3: // +RESP:GTERI with mask
			pkt := fmt.Sprintf("+RESP:GTERI,060100,%s,,00000007,0,1,1,0.9,64.5,274,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,003C,14281.0,,98,210100,20261209201502,%04X$", imei, rng.IntN(0xFFFF))
			return GeneratedSample{Wire: []byte(pkt), Hint: frame.ProtoQueclink, OrigIMEI: imei, Kind: "queclink"}
		default: // GTIGN / GTIGF / GTTOW / GTSPD / GTHBM / +BUFF
			codes := []string{"+RESP:GTIGN", "+RESP:GTIGF", "+RESP:GTTOW", "+RESP:GTSPD", "+RESP:GTHBM", "+BUFF:GTFRI"}
			hdr := codes[rng.IntN(len(codes))]
			pkt := fmt.Sprintf("%s,060100,%s,,0,0,1,1,0.9,64.5,274,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,003C,14281.0,,98,210100,20261209201502,%04X$", hdr, imei, rng.IntN(0xFFFF))
			return GeneratedSample{Wire: []byte(pkt), Hint: frame.ProtoQueclink, OrigIMEI: imei, Kind: "queclink"}
		}

	case "gt06":
		switch rng.IntN(5) {
		case 0: // 0x01 Login
			bcd, _ := frame.EncodeIMEIBCD(imei)
			out := make([]byte, 18)
			out[0], out[1], out[2], out[3] = 0x78, 0x78, 0x0D, 0x01
			copy(out[4:12], bcd)
			binary.BigEndian.PutUint16(out[12:14], uint16(rng.IntN(65535)))
			binary.BigEndian.PutUint16(out[14:16], frame.CRCITU(out[2:14]))
			out[16], out[17] = 0x0D, 0x0A
			return GeneratedSample{Wire: out, Hint: frame.ProtoGT06, OrigIMEI: imei, Kind: "gt06"}
		case 1: // 0x13 Heartbeat
			out := make([]byte, 15)
			out[0], out[1], out[2], out[3] = 0x78, 0x78, 0x0A, 0x13
			out[4], out[5], out[6], out[7], out[8] = 0x4C, 0x05, 0x04, 0x00, 0x02
			binary.BigEndian.PutUint16(out[9:11], uint16(rng.IntN(65535)))
			binary.BigEndian.PutUint16(out[11:13], frame.CRCITU(out[2:11]))
			out[13], out[14] = 0x0D, 0x0A
			return GeneratedSample{Wire: out, Hint: frame.ProtoGT06, Kind: "gt06"}
		case 2: // 10-byte Server ACK
			protos := []byte{0x01, 0x12, 0x13, 0x16, 0x22, 0x26}
			return GeneratedSample{Wire: frame.BuildGT06ACK(protos[rng.IntN(len(protos))], uint16(rng.IntN(65535))), Hint: frame.ProtoGT06, Kind: "gt06"}
		case 3: // 0x79 0x79 Extended length 0x22
			out := buildGT06Loc(rng, true, false)
			return GeneratedSample{Wire: out, Hint: frame.ProtoGT06, Kind: "gt06"}
		default: // 0x22 or 0x26 Alarm with 9B LBS
			isAlarm := rng.IntN(2) == 0
			out := buildGT06Loc(rng, false, isAlarm)
			return GeneratedSample{Wire: out, Hint: frame.ProtoGT06, Kind: "gt06"}
		}

	default: // calamp
		useASCII := rng.IntN(4) == 0
		useExtOpt := rng.IntN(4) == 0
		msgType := byte(2)
		switch rng.IntN(3) {
		case 0:
			msgType = 1
		case 2:
			msgType = 10
		}
		var out []byte
		opts := byte(0x83)
		if useExtOpt {
			opts |= 0x40
		}
		out = append(out, opts)
		if useASCII {
			out = append(out, byte(len(imei)))
			out = append(out, []byte(imei)...)
			out = append(out, 0x01, 0x04) // Type 4 ASCII
		} else {
			var bcd []byte
			if rng.IntN(2) == 0 {
				bcd, _ = frame.EncodeIMEIBCDTrailingF(imei)
			} else {
				bcd, _ = frame.EncodeIMEIBCD(imei)
			}
			out = append(out, 0x08)
			out = append(out, bcd...)
			out = append(out, 0x01, 0x02) // Type 2 IMEI BCD
		}
		if useExtOpt {
			out = append(out, 0x01, 0x01, 0x05, 0x11, 0x22, 0x33, 0x44, 0x55)
		}
		out = append(out, byte(rng.IntN(2)), msgType)
		seq := uint16(rng.IntN(65535))
		out = append(out, byte(seq>>8), byte(seq))

		nowUnix := uint32(time.Unix(1796847300, 0).Unix())
		lat := int32(rng.IntN(160_0000000) - 80_0000000)
		lon := int32(rng.IntN(340_0000000) - 170_0000000)

		switch msgType {
		case 2:
			var ev [38]byte
			binary.BigEndian.PutUint32(ev[0:4], nowUnix)
			binary.BigEndian.PutUint32(ev[4:8], nowUnix)
			binary.BigEndian.PutUint32(ev[8:12], uint32(lat))
			binary.BigEndian.PutUint32(ev[12:16], uint32(lon))
			binary.BigEndian.PutUint32(ev[16:20], uint32(int32(1800)))
			binary.BigEndian.PutUint32(ev[20:24], 1800)
			binary.BigEndian.PutUint16(ev[24:26], uint16(rng.IntN(360)))
			ev[26] = uint8(4 + rng.IntN(12))
			if rng.IntN(3) == 0 {
				ev[27] = 0x08
			}
			ev[33] = 9
			ev[34] = uint8(rng.IntN(2))
			ev[37] = uint8(1 + rng.IntN(20))
			out = append(out, ev[:]...)
		case 10:
			var ev [19]byte
			binary.BigEndian.PutUint32(ev[0:4], nowUnix)
			binary.BigEndian.PutUint32(ev[4:8], uint32(lat))
			binary.BigEndian.PutUint32(ev[8:12], uint32(lon))
			binary.BigEndian.PutUint16(ev[12:14], uint16(rng.IntN(360)))
			ev[14] = uint8(rng.IntN(120))
			ev[15] = uint8(rng.IntN(12))
			ev[17] = uint8(rng.IntN(2))
			ev[18] = uint8(rng.IntN(20))
			out = append(out, ev[:]...)
		}
		return GeneratedSample{Wire: out, Hint: frame.ProtoCalAmp, OrigIMEI: imei, Kind: "calamp"}
	}
}

func buildGT06Loc(rng *rand.Rand, extendedHeader, alarm bool) []byte {
	contentLen := 33
	proto := byte(0x22)
	if alarm {
		contentLen = 32
		proto = 0x26
	}
	c := make([]byte, contentLen)
	c[0], c[1], c[2], c[3], c[4], c[5] = 26, byte(1+rng.IntN(12)), byte(1+rng.IntN(28)), byte(rng.IntN(24)), byte(rng.IntN(60)), byte(rng.IntN(60))
	c[6] = 0xC0 | uint8(rng.IntN(14))
	latRaw := uint32(rng.IntN(89 * 1_800_000))
	lonRaw := uint32(rng.IntN(179 * 1_800_000))
	binary.BigEndian.PutUint32(c[7:11], latRaw)
	binary.BigEndian.PutUint32(c[11:15], lonRaw)
	c[15] = uint8(rng.IntN(140))
	cs := uint16(1<<12) | uint16(rng.IntN(360))
	if rng.IntN(2) == 0 {
		cs |= 1 << 10
	}
	if rng.IntN(2) == 0 {
		cs |= 1 << 11
	}
	binary.BigEndian.PutUint16(c[16:18], cs)
	if alarm {
		c[18] = 0x09 // LBS len
		c[27] = 0x46
		c[28] = uint8(rng.IntN(7))
		c[29] = 4
		c[30] = []byte{0x01, 0x02, 0x03, 0x06, 0x09}[rng.IntN(5)]
		c[31] = 0x02
	} else {
		c[26] = uint8(rng.IntN(2))
		binary.BigEndian.PutUint32(c[29:33], uint32(rng.IntN(10_000_000)))
	}

	pktLen := 1 + len(c) + 4
	hdrLen := 3
	if extendedHeader {
		hdrLen = 4
	}
	out := make([]byte, hdrLen+pktLen+2)
	if extendedHeader {
		out[0], out[1] = 0x79, 0x79
		binary.BigEndian.PutUint16(out[2:4], uint16(pktLen))
		out[4] = proto
		copy(out[5:5+len(c)], c)
		binary.BigEndian.PutUint16(out[5+len(c):7+len(c)], 7)
		ce := 7 + len(c)
		binary.BigEndian.PutUint16(out[ce:ce+2], frame.CRCITU(out[2:ce]))
		out[ce+2], out[ce+3] = 0x0D, 0x0A
	} else {
		out[0], out[1], out[2], out[3] = 0x78, 0x78, byte(pktLen), proto
		copy(out[4:4+len(c)], c)
		binary.BigEndian.PutUint16(out[4+len(c):6+len(c)], 7)
		ce := 6 + len(c)
		binary.BigEndian.PutUint16(out[ce:ce+2], frame.CRCITU(out[2:ce]))
		out[ce+2], out[ce+3] = 0x0D, 0x0A
	}
	return out
}

// Mutate applies an adversarial protocol mutation to base (or synthesizes pure noise).
func Mutate(rng *rand.Rand, base []byte, maxSize int) []byte {
	if maxSize <= 0 {
		maxSize = 4096
	}
	if len(base) == 0 || rng.IntN(8) == 0 {
		ln := rng.IntN(min(maxSize, 512) + 1)
		noise := make([]byte, ln)
		for i := range noise {
			noise[i] = byte(rng.IntN(256))
		}
		return noise
	}

	out := append([]byte(nil), base...)
	switch rng.IntN(10) {
	case 0: // Truncate at arbitrary byte boundary
		out = out[:rng.IntN(len(out))]
	case 1: // Bit flip 1..4 bytes
		flips := 1 + rng.IntN(4)
		for i := 0; i < flips && len(out) > 0; i++ {
			idx := rng.IntN(len(out))
			out[idx] ^= byte(1 << uint(rng.IntN(8)))
		}
	case 2: // Overwrite random length/count bytes with extreme values (0x00, 0xFF, 0x7F)
		extremes := []byte{0x00, 0x01, 0x7F, 0x80, 0xFF}
		for i := 0; i < 3 && len(out) > 0; i++ {
			out[rng.IntN(len(out))] = extremes[rng.IntN(len(extremes))]
		}
	case 3: // Trailing garbage bytes
		extra := 1 + rng.IntN(64)
		if len(out)+extra <= maxSize {
			for i := 0; i < extra; i++ {
				out = append(out, byte(rng.IntN(256)))
			}
		}
	case 4: // Back-to-back concatenated frames
		if len(out)*2 <= maxSize {
			out = append(out, out...)
		}
	case 5: // Uppercase/spaced hex encoding wrapper
		if len(out)*3 <= maxSize {
			out = []byte(strings.ToUpper(hex.EncodeToString(out)))
		}
	case 6: // Base64 wrapping
		b64 := base64.StdEncoding.EncodeToString(out)
		if len(b64) <= maxSize {
			out = []byte(b64)
		}
	case 7: // CSV / ASCII punctuation mutation (targets Queclink)
		s := string(out)
		switch rng.IntN(3) {
		case 0:
			s = strings.TrimSuffix(s, "$")
		case 1:
			s = strings.Replace(s, ",", ",,,", 1)
		default:
			s = "+RESP:GTFRI," + strings.Repeat("A,", rng.IntN(20)) + "$"
		}
		out = []byte(s)
	case 8: // Byte splice / delete range
		if len(out) > 4 {
			a := rng.IntN(len(out) - 1)
			b := a + rng.IntN(len(out)-a)
			out = append(out[:a], out[b:]...)
		}
	default: // Extend up to maxSize with boundary pattern
		pad := make([]byte, rng.IntN(256))
		for i := range pad {
			pad[i] = 0xFF
		}
		if len(out)+len(pad) <= maxSize {
			out = append(out, pad...)
		}
	}
	return out
}

// CheckInvariants verifies parser/redactor invariants on any wire/text sample without panicking.
func CheckInvariants(input []byte, hint frame.Protocol, origIMEI string) (checkOK, redactedOK bool, err error) {
	var imeis []string
	if origIMEI != "" {
		imeis = []string{origIMEI}
	}
	return CheckInvariantsWithIMEIs(input, hint, imeis)
}

// CheckInvariantsWithIMEIs verifies parser/redactor invariants and checks for leaks of any
// provided IMEI in ASCII, leading-zero BCD, or trailing-0xF BCD encodings.
func CheckInvariantsWithIMEIs(input []byte, hint frame.Protocol, origIMEIs []string) (checkOK, redactedOK bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("PANIC: %v", r)
		}
	}()

	wire, _ := frame.NormalizeInput(input)
	_ = frame.DetectProtocol(wire)

	rep, cerr := frame.Check(input, hint)
	if cerr != nil {
		return false, false, nil
	}
	if rep.OK && !rep.CRCOK {
		return false, false, fmt.Errorf("Check().OK==true with CRCOK==false (proto=%s)", rep.Protocol)
	}

	fr, derr := frame.DecodeInput(input, hint)
	if derr == nil && fr != nil && rep.OK {
		red, rerr := frame.Redact(input, hint)
		if rerr != nil {
			return true, false, fmt.Errorf("Redact failed on Check.OK packet (proto=%s): %w", fr.Protocol, rerr)
		}
		redRep, rcerr := frame.Check(red, hint)
		if rcerr != nil || !redRep.OK {
			return true, false, fmt.Errorf("Check(Redact) failed (proto=%s): err=%v diags=%+v", fr.Protocol, rcerr, redRep)
		}
		redWire, _ := frame.NormalizeInput(red)
		for _, origIMEI := range origIMEIs {
			if origIMEI == "" || origIMEI == frame.SyntheticSafeIMEI {
				continue
			}
			if bytes.Contains(redWire, []byte(origIMEI)) {
				return true, false, fmt.Errorf("original ASCII IMEI %s leaked in Redact output (proto=%s)", origIMEI, fr.Protocol)
			}
			if bcd, berr := frame.EncodeIMEIBCD(origIMEI); berr == nil && bytes.Contains(redWire, bcd) {
				return true, false, fmt.Errorf("original BCD IMEI %s leaked in Redact output (proto=%s)", origIMEI, fr.Protocol)
			}
			if bcdF, berr := frame.EncodeIMEIBCDTrailingF(origIMEI); berr == nil && bytes.Contains(redWire, bcdF) {
				return true, false, fmt.Errorf("original trailing-F BCD IMEI %s leaked in Redact output (proto=%s)", origIMEI, fr.Protocol)
			}
		}
		return true, true, nil
	}
	return false, false, nil
}
