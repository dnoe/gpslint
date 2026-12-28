package frame

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestQueclinkGVGTERIMaskAndStatusHex(t *testing.T) {
	// GV-series +RESP:GTERI with 8-hex ERI mask at fields[4], Number=1 at fields[8],
	// 12-field GNSS point, mileage 123.4 km, battery 88%, 6-hex status 210100 (ignition bit set),
	// followed by peripheral field before Send Time.
	line := "+RESP:GTERI,GV500,860000000000008,GV500,00000001,10,0,1,1,1.2,45.0,180,120.5,-122.084000,37.421998,20261224120000,0310,0410,1234,0001,00,123.4,00000:12:34,12,88,420100,TEMP:21.5,20261224120005,000A$"
	fr, err := DecodeQueclink([]byte(line))
	if err != nil {
		t.Fatalf("DecodeQueclink GTERI: %v", err)
	}
	if len(fr.Records) != 1 {
		t.Fatalf("records=%d, want 1", len(fr.Records))
	}
	rec := fr.Records[0]
	if !rec.GNSS.FixValid {
		t.Fatalf("expected valid GNSS fix")
	}
	var gotOdo, gotIgn, gotBat bool
	for _, io := range rec.IO {
		switch io.ID {
		case 16:
			gotOdo = io.IntVal == 123400
		case 239:
			gotIgn = io.IntVal == 1
		case 113:
			gotBat = io.IntVal == 88
		}
	}
	if !gotOdo || !gotIgn || !gotBat {
		t.Fatalf("missing expected IO (odo=%v ign=%v bat=%v) in %+v", gotOdo, gotIgn, gotBat, rec.IO)
	}
}

func TestGT06RedactScrubsTrailingLBSFor101A2A(t *testing.T) {
	for _, proto := range []byte{0x10, 0x1A, 0x2A} {
		// Content: 6B datetime + 1B sat/len + 4B lat + 4B lon + 1B speed + 2B course/status + 8B LBS + 4B extra
		content := make([]byte, 30)
		content[0], content[1], content[2] = 26, 12, 24
		content[3], content[4], content[5] = 12, 30, 0
		content[6] = 0xCC
		binary.BigEndian.PutUint32(content[7:11], 67359596)   // lat
		binary.BigEndian.PutUint32(content[11:15], 219751200) // lon
		content[15] = 50
		binary.BigEndian.PutUint16(content[16:18], 0x1400)
		secretTail := []byte{0x01, 0x36, 0x04, 0x10, 0xAB, 0xCD, 0x12, 0x34, 0x55, 0x66, 0x77, 0x88}
		copy(content[18:], secretTail)

		pktLen := 1 + len(content) + 2 + 2 // proto + content + serial + crc
		raw := make([]byte, 2+1+pktLen+2)
		raw[0], raw[1] = 0x78, 0x78
		raw[2] = byte(pktLen)
		raw[3] = proto
		copy(raw[4:], content)
		serialPos := 4 + len(content)
		binary.BigEndian.PutUint16(raw[serialPos:serialPos+2], 1)
		crcPos := serialPos + 2
		crc := CRCITU(raw[2:crcPos])
		binary.BigEndian.PutUint16(raw[crcPos:crcPos+2], crc)
		raw[crcPos+2], raw[crcPos+3] = 0x0D, 0x0A

		red, err := Redact(raw, ProtoGT06)
		if err != nil {
			t.Fatalf("proto 0x%02X Redact: %v", proto, err)
		}
		chk, err := Check(red, ProtoGT06)
		if err != nil || !chk.OK || !chk.CRCOK {
			t.Fatalf("proto 0x%02X Check(Redact) failed: chk=%+v err=%v", proto, chk, err)
		}
		redWire, _ := NormalizeInput(red)
		redTail := redWire[4+18 : 4+len(content)]
		if !bytes.Equal(redTail, make([]byte, len(secretTail))) {
			t.Fatalf("proto 0x%02X trailing LBS/PII not zeroed: %x", proto, redTail)
		}
	}
}

func TestQueclinkRejectsEmbeddedNewline(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"cr_in_header", "+RESP:GT\rHBD,060100,358901234567890,20261223123457,0002$"},
		{"lf_in_header", "+RESP:GT\nHBD,060100,358901234567890,20261223123457,0002$"},
		{"crlf_in_imei", "+RESP:GTHBD,060100,35890123\r\n4567890,20261223123457,0002$"},
		{"cr_in_imei", "+RESP:GTHBD,060100,35890123\r4567890,20261223123457,0002$"},
		{"lf_in_field", "+RESP:GTHBD,060100,358901234567890,20261223\n123457,0002$"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeQueclink([]byte(tc.raw)); err == nil {
				t.Fatalf("DecodeQueclink(%q) succeeded, want error", tc.raw)
			}
		})
	}
}
