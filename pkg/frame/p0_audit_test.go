package frame

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestStrictDetectAndDecodeRejectsGarbage(t *testing.T) {
	// Arbitrary hex / base64 garbage must NOT pass Check as calamp_lmdirect.
	for _, sample := range []string{
		"80DEADBEEFCAFE",
		"gAAlint12345",
		"+RESP:GTFRI,060100,,,GARBAGE$",
	} {
		rep, err := Check([]byte(sample), ProtoUnknown)
		if err == nil && rep != nil && rep.OK {
			t.Fatalf("expected Check(%q) to fail, got OK=true proto=%s", sample, rep.Protocol)
		}
	}

	// CalAmp Mobile ID Type = 4 with 8-char ASCII ID must preserve ASCII framing on Redact.
	pkt := []byte{
		0x83, 0x08, 'T', 'R', 'U', 'C', 'K', '0', '0', '1',
		0x01, 0x04, // mobile ID type = 4 (user-defined ASCII)
		0x00, 0x00, 0x00, 0x01, // service=0, msgType=0 (Null heartbeat), seq=1
	}
	fr, err := DecodeCalAmp(pkt)
	if err != nil {
		t.Fatalf("DecodeCalAmp ASCII ID failed: %v", err)
	}
	if fr.IMEI != "" {
		t.Fatalf("expected empty IMEI for 8-char ASCII ID, got %q", fr.IMEI)
	}
	red, err := Redact(pkt, ProtoCalAmp)
	if err != nil {
		t.Fatalf("Redact ASCII ID failed: %v", err)
	}
	if bytes.Contains(red, []byte("TRUCK001")) {
		t.Fatalf("Redact leaked TRUCK001: %x", red)
	}
	if !bytes.Contains(red, []byte("00000000")) {
		t.Fatalf("expected 8 ASCII '0' bytes after Redact, got %x", red)
	}
}

func TestRedactScrubsGT06QueclinkAndTeltonikaPII(t *testing.T) {
	// 1. GT06 0x94 info transfer: raw bytes must be zeroed and CRC valid.
	gt94 := []byte{0x78, 0x78, 0x0E, 0x94, 0x0A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x01, 0x00, 0x00, 0x0D, 0x0A}
	binary.BigEndian.PutUint16(gt94[15:17], CRCITU(gt94[2:15]))
	red94, err := Redact(gt94, ProtoGT06)
	if err != nil {
		t.Fatalf("Redact GT06 0x94 failed: %v", err)
	}
	if bytes.Contains(red94, []byte{0x11, 0x22, 0x33, 0x44}) {
		t.Fatalf("Redact GT06 0x94 leaked payload: %x", red94)
	}
	if rep, err := Check(red94, ProtoGT06); err != nil || !rep.OK {
		t.Fatalf("Check(redacted GT06 0x94) failed: rep=%+v err=%v", rep, err)
	}

	// 2. Unrecognized GT06 protocol byte must fail closed in Redact.
	gtBad := []byte{0x78, 0x78, 0x07, 0xFE, 0xAA, 0xBB, 0x00, 0x01, 0x00, 0x00, 0x0D, 0x0A}
	binary.BigEndian.PutUint16(gtBad[8:10], CRCITU(gtBad[2:8]))
	if _, err := Redact(gtBad, ProtoGT06); err == nil {
		t.Fatal("expected Redact to fail closed on unsupported GT06 protocol byte 0xFE")
	}

	// 3. Queclink indoor no-fix GTFRI must scrub cell tower MCC,MNC,LAC,CellID.
	noFix := "+RESP:GTFRI,060100,352093089123458,,0,0,1,1,0,0.0,0,0.0,,,,0310,0410,1A2B,003C,00,14281.0,,85,21,20261209201502,0001$"
	redNoFix, err := Redact([]byte(noFix), ProtoQueclink)
	if err != nil {
		t.Fatalf("Redact Queclink no-fix failed: %v", err)
	}
	rs := string(redNoFix)
	for _, leak := range []string{"352093089123458", "0310", "0410", "1A2B", "003C"} {
		if strings.Contains(rs, leak) {
			t.Fatalf("Redact Queclink no-fix leaked %q in %s", leak, rs)
		}
	}

	// 4. Queclink +RESP:GTCID must scrub ICCID.
	cid := "+RESP:GTCID,060100,352093089123458,,89014103211118510720,20261209201502,0002$"
	redCID, err := Redact([]byte(cid), ProtoQueclink)
	if err != nil {
		t.Fatalf("Redact Queclink GTCID failed: %v", err)
	}
	if strings.Contains(string(redCID), "89014103211118510720") {
		t.Fatalf("Redact Queclink GTCID leaked ICCID: %s", string(redCID))
	}

	// 5. Teltonika PII AVL IDs (IMSI 218, CCID 219-221, Driver Card 195-198, Driver Name 403).
	recs := []Record{{
		IO: []IOElement{
			{ID: 195, BytesHex: "11223344"},
			{ID: 218, UintVal: 310410123456789},
			{ID: 219, BytesHex: "89014103"},
			{ID: 403, BytesHex: "4A6F686E"},
		},
	}}
	scrubTeltonikaRecords(recs)
	for _, el := range recs[0].IO {
		if el.UintVal != 0 || strings.Trim(el.BytesHex, "0") != "" {
			t.Fatalf("scrubTeltonikaRecords failed to scrub IO %d: %+v", el.ID, el)
		}
	}
}
