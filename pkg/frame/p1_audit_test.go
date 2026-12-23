package frame

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

func TestTeltonikaCodec8ENXRoundTripAllSizes(t *testing.T) {
	cases := []struct {
		id  uint16
		hex string
	}{
		{331, ""},
		{332, "AA"},
		{333, "AABB"},
		{334, "AABBCCDD"},
		{385, "0102030405060708"},
		{256, strings.Repeat("41", 17)},
	}
	ios := make([]IOElement, 0, len(cases))
	for _, c := range cases {
		ios = append(ios, IOElement{
			ID:          c.id,
			Size:        len(c.hex) / 2,
			VariableLen: true,
			BytesHex:    c.hex,
		})
	}
	rec := Record{
		TimestampMs: 1765311300000,
		Priority:    1,
		GNSS: GNSSElement{
			LatE7:       374219983,
			LonE7:       -1220840000,
			AltitudeM:   15,
			HeadingDeg:  90,
			SpeedKmhX10: 500,
			Satellites:  10,
			FixValid:    true,
		},
		IO: ios,
	}
	wire, err := EncodeTeltonikaCodec8E([]Record{rec})
	if err != nil {
		t.Fatalf("EncodeTeltonikaCodec8E: %v", err)
	}
	fr, err := DecodeTeltonika(wire)
	if err != nil {
		t.Fatalf("DecodeTeltonika: %v", err)
	}
	if len(fr.Records) != 1 || len(fr.Records[0].IO) != len(cases) {
		t.Fatalf("expected %d NX IOs, got %+v", len(cases), fr.Records)
	}
	for i, c := range cases {
		got := fr.Records[0].IO[i]
		if got.ID != c.id || !got.VariableLen || got.BytesHex != c.hex {
			t.Fatalf("NX[%d] mismatch: got %+v want id=%d hex=%q", i, got, c.id, c.hex)
		}
	}
	red, err := Redact(wire, ProtoTeltonikaCodec8E)
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	rfr, err := DecodeTeltonika(red)
	if err != nil {
		t.Fatalf("DecodeTeltonika(red): %v", err)
	}
	if len(rfr.Records[0].IO) != len(cases) {
		t.Fatalf("Redact dropped NX elements: got %d want %d", len(rfr.Records[0].IO), len(cases))
	}
}

func TestTeltonikaCodec8RejectsLargeIDAndZeroRecords(t *testing.T) {
	rec := Record{
		TimestampMs: 1765311300000,
		GNSS:        GNSSElement{LatE7: 370000000, LonE7: -1220000000, Satellites: 8, FixValid: true},
		IO:          []IOElement{{ID: 272, Size: 2, UintVal: 1}},
	}
	if _, err := EncodeTeltonikaCodec8([]Record{rec}); err == nil {
		t.Fatal("expected EncodeTeltonikaCodec8 to reject IO ID 272")
	}
	zeroBody := []byte{0x08, 0x00, 0x00}
	if _, err := DecodeTeltonika(wrapTeltonikaTCP(zeroBody)); err == nil {
		t.Fatal("expected DecodeTeltonika to reject 0-record Codec 8 frame")
	}
}

func TestTeltonikaCodec12RequestHasNoAckAndBadCRCHasNoAck(t *testing.T) {
	req := BuildTeltonikaCodec12Frame(0x05, "getinfo")
	fr, err := DecodeTeltonika(req)
	if err != nil {
		t.Fatalf("DecodeTeltonika codec12 req: %v", err)
	}
	if fr.AckHex != "" || len(fr.AckBytes) != 0 {
		t.Fatalf("expected empty AckHex for Codec 12 0x05, got %q", fr.AckHex)
	}
	bad := append([]byte(nil), req...)
	bad[len(bad)-1] ^= 0xFF
	bfr, err := DecodeTeltonika(bad)
	if err != nil {
		t.Fatalf("DecodeTeltonika bad crc: %v", err)
	}
	if bfr.CRCOK || bfr.AckHex != "" {
		t.Fatalf("expected !CRCOK and empty AckHex, got crc=%v ack=%q", bfr.CRCOK, bfr.AckHex)
	}
}

func TestGT06Proto10And22TwoByteMNCAnd27LargeLBS(t *testing.T) {
	buildGT06 := func(proto byte, content []byte) []byte {
		pktLen := 1 + len(content) + 4
		out := make([]byte, 2+1+pktLen+2)
		out[0], out[1], out[2], out[3] = 0x78, 0x78, byte(pktLen), proto
		copy(out[4:], content)
		binary.BigEndian.PutUint16(out[4+len(content):6+len(content)], 7)
		ce := 6 + len(content)
		binary.BigEndian.PutUint16(out[ce:ce+2], CRCITU(out[2:ce]))
		out[ce+2], out[ce+3] = 0x0D, 0x0A
		return out
	}
	baseLoc := func() []byte {
		c := make([]byte, 18)
		c[0], c[1], c[2], c[3], c[4], c[5] = 25, 12, 9, 10, 0, 0
		c[6] = 0xCC
		binary.BigEndian.PutUint32(c[7:11], 66600000)
		binary.BigEndian.PutUint32(c[11:15], 219600000)
		c[15] = 40
		binary.BigEndian.PutUint16(c[16:18], (1<<12)|(1<<11)|(1<<10)|90)
		return c
	}

	// 0x10 classic location
	p10, err := DecodeGT06(buildGT06(0x10, baseLoc()))
	if err != nil || len(p10.Records) != 1 {
		t.Fatalf("DecodeGT06(0x10) = %+v err=%v", p10, err)
	}

	// 0x22 with 2-byte MNC (MCC = 0x8136)
	c22 := append(baseLoc(), 0x81, 0x36, 0x01, 0x9A, 0x1A, 0x2B, 0x00, 0x00, 0x3C, 0x01, 0x00, 0x00, 0x00, 0x01, 0x23, 0x45)
	p22 := buildGT06(0x22, c22)
	d22, err := DecodeGT06(p22)
	if err != nil || len(d22.Records) != 1 {
		t.Fatalf("DecodeGT06(0x22 2B MNC): %v", err)
	}
	var gotACC uint64
	var gotMile uint64
	for _, io := range d22.Records[0].IO {
		if io.ID == 239 {
			gotACC = io.UintVal
		}
		if io.ID == 16 {
			gotMile = io.UintVal
		}
	}
	if gotACC != 1 || gotMile != 0x00012345 {
		t.Fatalf("0x22 2B MNC got acc=%d mile=0x%X, want 1 and 0x12345", gotACC, gotMile)
	}
	r22, err := Redact(p22, ProtoGT06)
	if err != nil {
		t.Fatalf("Redact(0x22 2B MNC): %v", err)
	}
	dr22, err := DecodeGT06(r22)
	if err != nil || dr22.Records[0].IO[0].UintVal != 1 {
		t.Fatalf("Redact(0x22 2B MNC) corrupted ACC: %+v err=%v", dr22, err)
	}

	// 0x27 with lbsLen=21 + 5B status + 4B mileage
	c27 := append(baseLoc(), 21)
	c27 = append(c27, make([]byte, 21)...)
	c27 = append(c27, 0x02, 0x05, 0x04, 0x01, 0x00) // termInfo(ACC=1), volt, gsm, SOS(0x01), lang
	c27 = append(c27, 0x00, 0x00, 0x10, 0x00)       // mileage=4096
	p27 := buildGT06(0x27, c27)
	d27, err := DecodeGT06(p27)
	if err != nil || len(d27.Records) != 1 || d27.Records[0].AlarmCode != 0x01 {
		t.Fatalf("DecodeGT06(0x27 lbsLen=21) alarm mismatch: %+v err=%v", d27, err)
	}
	r27, err := Redact(p27, ProtoGT06)
	if err != nil {
		t.Fatalf("Redact(0x27 lbsLen=21): %v", err)
	}
	dr27, err := DecodeGT06(r27)
	if err != nil || dr27.Records[0].AlarmCode != 0x01 {
		t.Fatalf("Redact(0x27 lbsLen=21) zeroed alarm code: %+v err=%v", dr27, err)
	}
}

func TestQueclinkACKScrubsPasswordAndCheckFlagsHeadingAndTimestamp(t *testing.T) {
	ack := "+ACK:GTSRI,060100,350000000000006,supersecret,20261209120000,0001$"
	fr, err := DecodeQueclink([]byte(ack))
	if err != nil {
		t.Fatalf("DecodeQueclink ack: %v", err)
	}
	if fr.Command == nil || strings.Contains(fr.Command.Text, "supersecret") {
		t.Fatalf("expected password scrubbed from Command.Text, got %+v", fr.Command)
	}

	// Heading > 360 and negative TimestampMs must fail Check().
	rec := Record{
		TimestampMs: -1000,
		GNSS: GNSSElement{
			LatE7:      370000000,
			LonE7:      -1220000000,
			HeadingDeg: 500,
			Satellites: 8,
			FixValid:   true,
		},
	}
	wire, err := EncodeTeltonikaCodec8E([]Record{rec})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	rep, err := Check([]byte(hex.EncodeToString(wire)), ProtoTeltonikaCodec8E)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if rep.OK {
		t.Fatalf("expected Check OK=false for HeadingDeg=500 and negative TimestampMs, got %+v", rep)
	}
	var sawHdg, sawTS bool
	for _, d := range rep.Diagnostics {
		if d.Code == "ERR_HEADING_RANGE" {
			sawHdg = true
		}
		if d.Code == "ERR_TIMESTAMP_RANGE" {
			sawTS = true
		}
	}
	if !sawHdg || !sawTS {
		t.Fatalf("expected ERR_HEADING_RANGE and ERR_TIMESTAMP_RANGE, got %+v", rep.Diagnostics)
	}
}
