package frame

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestCalAmpModeAAndAccumulatorsAndType3Error(t *testing.T) {
	realIMEI := "352093089123458"
	bcd, err := EncodeIMEIBCD(realIMEI)
	if err != nil {
		t.Fatal(err)
	}

	// Build raw Type 2 body (40B: 38B core + 2B Accums/Spare) + 1 accumulator (4B) with accType=2 (0x80) and accCount=1 -> Accums=0x81.
	inner := make([]byte, 0, 96)
	inner = append(inner, 0x87, 0x08) // MobileID + Type + AuthWord
	inner = append(inner, bcd...)
	inner = append(inner, 0x01, 0x02) // BCD type 2
	inner = append(inner, 0x06)
	inner = append(inner, []byte("secret")...)
	inner = append(inner, 0x01, 0x02, 0x00, 0x0B) // Service=AckReq, MsgType=2, Seq=11

	var ev [40]byte
	binary.BigEndian.PutUint32(ev[0:4], 1796847300)
	binary.BigEndian.PutUint32(ev[4:8], 1796847300)
	binary.BigEndian.PutUint32(ev[8:12], uint32FromInt32(374219983))
	binary.BigEndian.PutUint32(ev[12:16], uint32FromInt32(-1220840000))
	binary.BigEndian.PutUint32(ev[16:20], 1500)
	binary.BigEndian.PutUint32(ev[20:24], 2000)
	binary.BigEndian.PutUint16(ev[24:26], 90)
	ev[26] = 10
	ev[33] = 8
	ev[34] = 0x01
	ev[37] = 0x04
	ev[38] = 0x81 // accType=2 (bit7 set!), accCount=1
	ev[39] = 0x00
	inner = append(inner, ev[:]...)
	inner = append(inner, 0x00, 0x00, 0x01, 0x02) // 1 accumulator (4B)

	// Wrap in Mode A 2-byte big-endian TCP length prefix.
	modeA := make([]byte, 2+len(inner))
	binary.BigEndian.PutUint16(modeA[0:2], uint16(len(inner)))
	copy(modeA[2:], inner)

	if got := DetectProtocol(modeA); got != ProtoCalAmp {
		t.Fatalf("DetectProtocol(ModeA)=%s want %s", got, ProtoCalAmp)
	}
	if auth := ExtractCalAmpAuthWord(modeA); auth != "secret" {
		t.Fatalf("ExtractCalAmpAuthWord(ModeA)=%q want secret", auth)
	}
	fr, err := DecodeCalAmp(modeA)
	if err != nil {
		t.Fatalf("DecodeCalAmp(ModeA) failed: %v", err)
	}
	if fr.IMEI != realIMEI || len(fr.Records) != 1 || fr.Records[0].GNSS.LatE7 != 374219983 {
		t.Fatalf("unexpected decoded Mode A frame: %+v", fr)
	}
	if len(fr.AckBytes) < 12 || int(binary.BigEndian.Uint16(fr.AckBytes[0:2])) != len(fr.AckBytes)-2 {
		t.Fatalf("expected 2-byte Mode A ACK length prefix, got %X", fr.AckBytes)
	}
	chk, err := Check(modeA, ProtoCalAmp)
	if err != nil || !chk.OK {
		t.Fatalf("Check(ModeA) failed: %+v err=%v", chk, err)
	}
	red, err := Redact(modeA, ProtoCalAmp)
	if err != nil {
		t.Fatalf("Redact(ModeA) failed: %v", err)
	}
	if len(red) != len(modeA) || int(binary.BigEndian.Uint16(red[0:2])) != len(red)-2 {
		t.Fatalf("Redact(ModeA) corrupted Mode A length prefix: %X", red)
	}
	if bytes.Contains(red, bcd) || bytes.Contains(red, []byte("secret")) {
		t.Fatalf("Redact(ModeA) leaked sensitive bytes: %X", red)
	}
	if rchk, rerr := Check(red, ProtoCalAmp); rerr != nil || !rchk.OK {
		t.Fatalf("Check(Redact(ModeA)) failed: %+v err=%v", rchk, rerr)
	}

	// Mode B CalAmpFrameLen: split right at payloadStart+38 must ask for more bytes.
	payloadStart := len(inner) - 44
	if _, _, needMore, err := CalAmpFrameLen(inner[:payloadStart+38]); err != nil || !needMore {
		t.Fatalf("CalAmpFrameLen split at 38B want needMore=true, got needMore=%v err=%v", needMore, err)
	}
	// accType=2 (0x80) | accCount=1 => total = payloadStart + 40 + 4.
	fl, pl, needMore, err := CalAmpFrameLen(inner)
	if err != nil || needMore || pl != 0 || fl != len(inner) {
		t.Fatalf("CalAmpFrameLen Mode B Type2 acc=0x81 = (%d, %d, %v, %v), want (%d, 0, false, nil)", fl, pl, needMore, err, len(inner))
	}
	// accType=1 (0x40) | accCount=2 must NOT mask-leak +64 accumulators.
	inner40 := append([]byte(nil), inner...)
	inner40[payloadStart+38] = 0x42
	inner40 = append(inner40, 0x00, 0x00, 0x03, 0x04)
	fl40, _, needMore, err := CalAmpFrameLen(inner40)
	if err != nil || needMore || fl40 != len(inner40) {
		t.Fatalf("CalAmpFrameLen Mode B Type2 acc=0x42 = (%d, %v, %v), want (%d, false, nil)", fl40, needMore, err, len(inner40))
	}

	// Mode B Type 8 Locate Report: split at payloadStart+36 must request more; acc=0x81 parses 38+4 bytes.
	t8 := []byte{0x83, 0x08}
	t8 = append(t8, bcd...)
	t8 = append(t8, 0x01, 0x02, 0x01, 0x08, 0x00, 0x0C) // header
	pStart8 := len(t8)
	var loc [38]byte
	loc[36] = 0x81
	t8 = append(t8, loc[:]...)
	t8 = append(t8, 0x01, 0x02, 0x03, 0x04)
	if _, _, needMore, err := CalAmpFrameLen(t8[:pStart8+36]); err != nil || !needMore {
		t.Fatalf("Type 8 split at 36B want needMore=true, got needMore=%v err=%v", needMore, err)
	}
	if fl8, _, needMore, err := CalAmpFrameLen(t8); err != nil || needMore || fl8 != len(t8) {
		t.Fatalf("Type 8 acc=0x81 = (%d, %v, %v), want (%d, false, nil)", fl8, needMore, err, len(t8))
	}

	// Mode B Type 3 ID Report must fail loudly instead of returning len(acc) and swallowing coalesced frames.
	t3 := append([]byte{0x83, 0x08}, bcd...)
	t3 = append(t3, 0x01, 0x02, 0x01, 0x03, 0x00, 0x0D, 0xAA, 0xBB)
	t3Coalesced := append(t3, inner...)
	if _, _, _, err := CalAmpFrameLen(t3Coalesced); err == nil {
		t.Fatalf("expected error for Mode B Type 3 coalesced frame, got nil")
	}
}

func TestGT06TimeCheck0x8AAnd4GHeartbeat0x23(t *testing.T) {
	// 0x8A Time Check Request (10 bytes, pktLen=5, empty content)
	req8A := make([]byte, 10)
	req8A[0], req8A[1], req8A[2], req8A[3] = 0x78, 0x78, 0x05, 0x8A
	binary.BigEndian.PutUint16(req8A[4:6], 0x002A)
	binary.BigEndian.PutUint16(req8A[6:8], CRCITU(req8A[2:6]))
	req8A[8], req8A[9] = 0x0D, 0x0A

	fr8A, err := DecodeGT06(req8A)
	if err != nil {
		t.Fatalf("DecodeGT06(0x8A) failed: %v", err)
	}
	if fr8A.ReportType != "GT06_TIME_0x8A" || !fr8A.IsHandshakeOnly {
		t.Fatalf("unexpected 0x8A frame: %+v", fr8A)
	}
	if len(fr8A.AckBytes) != 16 || fr8A.AckBytes[2] != 0x0B || fr8A.AckBytes[3] != 0x8A || fr8A.AckBytes[14] != 0x0D || fr8A.AckBytes[15] != 0x0A {
		t.Fatalf("expected 16-byte 0x8A UTC ACK, got %X", fr8A.AckBytes)
	}
	wantCRC := CRCITU(fr8A.AckBytes[2:12])
	gotCRC := binary.BigEndian.Uint16(fr8A.AckBytes[12:14])
	if wantCRC != gotCRC {
		t.Fatalf("0x8A ACK CRC mismatch: got 0x%04X want 0x%04X", gotCRC, wantCRC)
	}
	fixedACK := BuildGT06TimeACK(0x1234, time.Date(2026, 12, 18, 9, 8, 7, 0, time.UTC))
	if fixedACK[4] != 26 || fixedACK[5] != 12 || fixedACK[6] != 18 || fixedACK[7] != 9 || fixedACK[8] != 8 || fixedACK[9] != 7 {
		t.Fatalf("unexpected BuildGT06TimeACK timestamp bytes: %X", fixedACK[4:10])
	}

	// 0x23 4G LTE Heartbeat (content len >= 3)
	hb23 := make([]byte, 15)
	hb23[0], hb23[1], hb23[2], hb23[3] = 0x78, 0x78, 0x0A, 0x23
	copy(hb23[4:9], []byte{0x44, 0x05, 0x03, 0x00, 0x01})
	binary.BigEndian.PutUint16(hb23[9:11], 0x0007)
	binary.BigEndian.PutUint16(hb23[11:13], CRCITU(hb23[2:11]))
	hb23[13], hb23[14] = 0x0D, 0x0A

	fr23, err := DecodeGT06(hb23)
	if err != nil {
		t.Fatalf("DecodeGT06(0x23) failed: %v", err)
	}
	if !fr23.IsHeartbeat || !bytes.Equal(fr23.AckBytes, BuildGT06ACK(0x23, 7)) {
		t.Fatalf("expected 0x23 IsHeartbeat=true with 10B ACK, got %+v", fr23)
	}
}

func TestRedactScrubsCellTowerLBSAnd1WireROMIDs(t *testing.T) {
	// 1. Teltonika Codec 8E with 1-Wire ROM IDs (76,77,79,80) + Cell ID/LAC/PLMN (205,206,241,636)
	telWire, err := EncodeTeltonikaCodec8E([]Record{{
		TimestampMs: 1796847300000,
		Priority:    1,
		EventIOID:   239,
		GNSS:        GNSSElement{LatE7: 374219983, LonE7: -1220840000, AltitudeM: 18, HeadingDeg: 90, SpeedKmhX10: 550, Satellites: 12},
		IO: []IOElement{
			{ID: 76, Size: 8, UintVal: 0x28FF1234567890AB, IntVal: 0x28FF1234567890AB},
			{ID: 77, Size: 8, UintVal: 0x28FF2234567890CD},
			{ID: 79, Size: 8, UintVal: 0x28FF3234567890EF},
			{ID: 80, Size: 8, UintVal: 0x28FF423456789012},
			{ID: 205, Size: 2, UintVal: 0x1A2B, IntVal: 0x1A2B},
			{ID: 206, Size: 2, UintVal: 0x3C4D, IntVal: 0x3C4D},
			{ID: 241, Size: 4, UintVal: 310410, IntVal: 310410},
			{ID: 636, Size: 4, UintVal: 0x056789AB, IntVal: 0x056789AB},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	redTel, err := Redact(telWire, ProtoTeltonikaCodec8E)
	if err != nil {
		t.Fatal(err)
	}
	chkTel, err := Check(redTel, ProtoTeltonikaCodec8E)
	if err != nil || !chkTel.OK {
		t.Fatalf("Check(Redact(teltonika)) failed: %+v err=%v", chkTel, err)
	}
	frTel, err := DecodeTeltonika(redTel)
	if err != nil {
		t.Fatal(err)
	}
	for _, io := range frTel.Records[0].IO {
		if io.UintVal != 0 || io.IntVal != 0 {
			t.Fatalf("Teltonika sensitive IO %d not zeroed after Redact: %+v", io.ID, io)
		}
	}

	// 2. Queclink GTFRI with distinctive MCC/MNC/LAC/CellID
	ql := "+RESP:GTFRI,060100,352093089123458,,0,0,1,1,0.9,55.0,90,18.0,-122.084000,37.421998,20261210150000,0310,0410,7B9E,88C4,14281.0,,98,210100,20261210150001,000F$\r\n"
	redQL, err := Redact([]byte(ql), ProtoQueclink)
	if err != nil {
		t.Fatal(err)
	}
	redQLStr := string(redQL)
	for _, leak := range []string{"352093089123458", "37.421998", "-122.084000", "0310", "0410", "7B9E", "88C4"} {
		if strings.Contains(redQLStr, leak) {
			t.Fatalf("Queclink Redact leaked %q in %s", leak, redQLStr)
		}
	}
	if chkQL, err := Check(redQL, ProtoQueclink); err != nil || !chkQL.OK {
		t.Fatalf("Check(Redact(queclink)) failed: %+v err=%v", chkQL, err)
	}

	// 3. GT06 0x22 location & 0xA0 4G LTE location & 0x27 4G alarm
	wrapGT06 := func(proto byte, content []byte) []byte {
		pktLen := 1 + len(content) + 4
		out := make([]byte, 2+1+pktLen+2)
		out[0], out[1], out[2], out[3] = 0x78, 0x78, byte(pktLen), proto
		copy(out[4:], content)
		binary.BigEndian.PutUint16(out[4+len(content):6+len(content)], 9)
		ce := 6 + len(content)
		binary.BigEndian.PutUint16(out[ce:ce+2], CRCITU(out[2:ce]))
		out[ce+2], out[ce+3] = 0x0D, 0x0A
		return out
	}
	// 0x22 (18B GNSS + 8B LBS + 7B trailing)
	c22 := make([]byte, 33)
	c22[0], c22[1], c22[2], c22[3], c22[4], c22[5] = 26, 12, 18, 8, 0, 0
	c22[6] = 0xCB
	binary.BigEndian.PutUint32(c22[7:11], 67355970)
	binary.BigEndian.PutUint32(c22[11:15], 219751200)
	binary.BigEndian.PutUint16(c22[16:18], (1<<12)|(1<<11)|(1<<10)|90)
	copy(c22[18:26], []byte{0x01, 0x36, 0x41, 0x7A, 0x8B, 0x9C, 0xAD, 0xBE})
	c22[26] = 0x01
	binary.BigEndian.PutUint32(c22[29:33], 123456)
	raw22 := wrapGT06(0x22, c22)
	red22, err := Redact(raw22, ProtoGT06)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(red22, []byte{0x7A, 0x8B, 0x9C, 0xAD, 0xBE}) {
		t.Fatalf("GT06 0x22 Redact leaked LBS bytes: %X", red22)
	}
	if chk22, err := Check(red22, ProtoGT06); err != nil || !chk22.OK {
		t.Fatalf("Check(Redact(GT06 0x22)) failed: %+v err=%v", chk22, err)
	}

	// 0xA0 (18B GNSS + 16B 4G LBS with 2B MNC flag 0x80 + 7B trailing)
	cA0 := make([]byte, 41)
	copy(cA0[:18], c22[:18])
	cA0[18], cA0[19] = 0x81, 0x36 // 0x8000 flag set => 16B LBS
	copy(cA0[20:34], []byte{0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66})
	cA0[34] = 0x01 // ACC ON at offset 18+16
	binary.BigEndian.PutUint32(cA0[37:41], 777000)
	rawA0 := wrapGT06(0xA0, cA0)
	redA0, err := Redact(rawA0, ProtoGT06)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(redA0, []byte{0xDE, 0xAD, 0xBE, 0xEF}) {
		t.Fatalf("GT06 0xA0 Redact leaked 4G LBS bytes: %X", redA0)
	}
	frA0, err := DecodeGT06(redA0)
	if err != nil || !frA0.CRCOK || len(frA0.Records) != 1 || len(frA0.Records[0].Events) == 0 || frA0.Records[0].Events[0] != "ignition_on" {
		t.Fatalf("DecodeGT06(Redact(0xA0)) broke ACC offset: %+v err=%v", frA0, err)
	}

	// 0x27 (18B GNSS + 16B 4G LBS + 5B status)
	c27 := make([]byte, 18+16+5)
	copy(c27[:18], c22[:18])
	c27[18], c27[19] = 0x81, 0x36
	copy(c27[20:34], []byte{0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC})
	c27[34] = 0x02 // ACC on
	c27[37] = 0x01 // SOS alarm
	raw27 := wrapGT06(0x27, c27)
	red27, err := Redact(raw27, ProtoGT06)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(red27, []byte{0xFE, 0xDC, 0xBA, 0x98}) {
		t.Fatalf("GT06 0x27 Redact leaked 4G LBS bytes: %X", red27)
	}
	fr27, err := DecodeGT06(red27)
	if err != nil || !fr27.CRCOK || len(fr27.Records) != 1 || fr27.Records[0].AlarmCode != 0x01 {
		t.Fatalf("DecodeGT06(Redact(0x27)) broke alarm status: %+v err=%v (%s)", fr27, err, hex.EncodeToString(red27))
	}
}
