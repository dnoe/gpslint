package frame

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestNIT645CalAmpTrailingFAndOptionsExtensionAndTypes(t *testing.T) {
	realIMEI := "352093089123458"
	bcdF, err := EncodeIMEIBCDTrailingF(realIMEI)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ToUpper(hex.EncodeToString(bcdF)) != "352093089123458F" {
		t.Fatalf("unexpected trailing-0xF BCD: %X", bcdF)
	}

	// Build Type 2 Event Report with Bit0(ID=trailing-0xF BCD), Bit1(Type=2), Bit2(AuthWord="secret_pw"), Bit6(ExtMask=0x03 -> ESN + VIN).
	pkt := make([]byte, 0, 128)
	pkt = append(pkt, 0x80|0x01|0x02|0x04|0x40) // 0xC7
	pkt = append(pkt, 0x08)
	pkt = append(pkt, bcdF...)
	pkt = append(pkt, 0x01, 0x02) // Mobile ID Type = 2
	pkt = append(pkt, byte(len("secret_pw")))
	pkt = append(pkt, []byte("secret_pw")...)
	pkt = append(pkt, 0x01, 0x03) // ExtLen=1, ExtMask=0x03 (Bit0=ESN, Bit1=VIN)
	pkt = append(pkt, 0x05, 0x11, 0x22, 0x33, 0x44, 0x55)
	pkt = append(pkt, 0x03, 'V', 'I', 'N')
	pkt = append(pkt, 0x01, 0x02, 0x00, 0x2A) // Service=1(AckReq), MsgType=2(Event), Seq=42
	var ev [38]byte
	binary.BigEndian.PutUint32(ev[0:4], 1796847300)
	binary.BigEndian.PutUint32(ev[4:8], 1796847300)
	binary.BigEndian.PutUint32(ev[8:12], uint32FromInt32(374219983))
	binary.BigEndian.PutUint32(ev[12:16], uint32FromInt32(-1220840000))
	binary.BigEndian.PutUint32(ev[16:20], 1800)
	binary.BigEndian.PutUint32(ev[20:24], 1800)
	binary.BigEndian.PutUint16(ev[24:26], 180)
	ev[26] = 10
	ev[33] = 9
	ev[34] = 0x01
	ev[37] = 0x05
	pkt = append(pkt, ev[:]...)

	fr, err := DecodeCalAmp(pkt)
	if err != nil {
		t.Fatalf("DecodeCalAmp(0xC7 trailing-0xF) failed: %v", err)
	}
	if fr.IMEI != realIMEI || fr.DeviceID != realIMEI {
		t.Fatalf("IMEI=%q DeviceID=%q want %q", fr.IMEI, fr.DeviceID, realIMEI)
	}
	if gotAuth := ExtractCalAmpAuthWord(pkt); gotAuth != "secret_pw" {
		t.Fatalf("ExtractCalAmpAuthWord=%q want secret_pw", gotAuth)
	}
	if len(fr.Records) != 1 || fr.Records[0].GNSS.LatE7 != 374219983 || fr.Records[0].AlarmCode != 5 {
		t.Fatalf("unexpected CalAmp Type2 record: %+v", fr.Records)
	}
	chk, err := Check(pkt, ProtoCalAmp)
	if err != nil || !chk.OK {
		t.Fatalf("Check failed: %+v err=%v", chk, err)
	}
	// Base64 starting with 'x'/'y' (0xC7 encodes to 'x...' in Base64)
	b64 := base64.StdEncoding.EncodeToString(pkt)
	if b64[0] != 'x' && b64[0] != 'y' {
		t.Fatalf("expected Base64 starting with 'x'/'y' for 0xC7, got %q", b64[:4])
	}
	if frB64, err := DecodeInput([]byte(b64), ""); err != nil || frB64.IMEI != realIMEI {
		t.Fatalf("DecodeInput(b64 starting with %q) failed: %+v err=%v", b64[0], frB64, err)
	}

	// Redact must scrub IMEI (preserving 0xF low pad), AuthWord, Bit 6 ESN/VIN, and coords.
	red, err := Redact(pkt, ProtoCalAmp)
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if bytes.Contains(red, bcdF) || bytes.Contains(red, []byte("secret_pw")) || bytes.Contains(red, []byte{0x11, 0x22, 0x33, 0x44, 0x55}) || bytes.Contains(red, []byte("VIN")) {
		t.Fatalf("CalAmp Redact leaked sensitive fields: %X", red)
	}
	if rChk, rErr := Check(red, ProtoCalAmp); rErr != nil || !rChk.OK {
		t.Fatalf("Check(Redact) failed: %+v err=%v", rChk, rErr)
	}

	// Types 0 (Null Heartbeat), 3 (ID Report), and 8 (Locate Report)
	buildSimple := func(msgType byte, body []byte) []byte {
		b := []byte{0x83, 0x08}
		b = append(b, bcdF...)
		b = append(b, 0x01, 0x02, 0x01, msgType, 0x00, 0x07)
		return append(b, body...)
	}
	if fr0, err := DecodeCalAmp(buildSimple(0, nil)); err != nil || !fr0.IsHeartbeat || fr0.AckHex == "" {
		t.Fatalf("CalAmp Type 0 failed: %+v err=%v", fr0, err)
	}
	if fr3, err := DecodeCalAmp(buildSimple(3, []byte{0x01, 0x02, 0x03})); err != nil || !fr3.IsHandshakeOnly {
		t.Fatalf("CalAmp Type 3 failed: %+v err=%v", fr3, err)
	}
	pkt8 := buildSimple(8, ev[:36])
	fr8, err := DecodeCalAmp(pkt8)
	if err != nil || len(fr8.Records) != 1 || fr8.Records[0].GNSS.LatE7 != 374219983 || fr8.Records[0].AlarmCode != 0 {
		t.Fatalf("CalAmp Type 8 failed: %+v err=%v", fr8, err)
	}
	red8, err := Redact(pkt8, ProtoCalAmp)
	if err != nil {
		t.Fatal(err)
	}
	if fr8Red, err := DecodeCalAmp(red8); err != nil || fr8Red.Records[0].GNSS.LatE7 != int64(syntheticLatE7) {
		t.Fatalf("CalAmp Type 8 Redact leaked coords: %+v err=%v", fr8Red, err)
	}
}

func buildTestGT06Frame(proto byte, content []byte, serial uint16) []byte {
	pktLen := 1 + len(content) + 4
	out := make([]byte, 2+1+pktLen+2)
	out[0], out[1], out[2], out[3] = 0x78, 0x78, byte(pktLen), proto
	copy(out[4:], content)
	binary.BigEndian.PutUint16(out[4+len(content):6+len(content)], serial)
	ce := 6 + len(content)
	binary.BigEndian.PutUint16(out[ce:ce+2], CRCITU(out[2:ce]))
	out[ce+2], out[ce+3] = 0x0D, 0x0A
	return out
}

func TestNIT645GT06_4G_Commands_And_LBS9(t *testing.T) {
	// Shared 18B GPS header
	var hdr [18]byte
	hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5] = 26, 12, 9, 20, 15, 0
	hdr[6] = 0xCC
	binary.BigEndian.PutUint32(hdr[7:11], 67355970)
	binary.BigEndian.PutUint32(hdr[11:15], 219751200)
	hdr[15] = 72
	binary.BigEndian.PutUint16(hdr[16:18], (1<<12)|(1<<11)|(1<<10)|90)

	// 1. 0xA0 with 2B MNC (MCC bit 15 set -> 16B LBS) + ACC + Mileage
	cA0 := make([]byte, 18+16+7)
	copy(cA0[:18], hdr[:])
	binary.BigEndian.PutUint16(cA0[18:20], 0x8136) // MCC with high bit set -> 2B MNC
	cA0[18+16] = 0x01                              // ACC ON
	binary.BigEndian.PutUint32(cA0[18+16+3:18+16+7], 123456)
	pktA0 := buildTestGT06Frame(0xA0, cA0, 11)
	frA0, err := DecodeGT06(pktA0)
	if err != nil || len(frA0.Records) != 1 || frA0.AckHex == "" {
		t.Fatalf("GT06 0xA0 failed: %+v err=%v", frA0, err)
	}
	if len(frA0.Records[0].IO) < 2 || frA0.Records[0].IO[0].UintVal != 1 || frA0.Records[0].IO[1].UintVal != 123456 {
		t.Fatalf("GT06 0xA0 IO mismatch: %+v", frA0.Records[0].IO)
	}
	redA0, err := Redact(pktA0, ProtoGT06)
	if err != nil {
		t.Fatal(err)
	}
	if frA0Red, err := DecodeGT06(redA0); err != nil || frA0Red.Records[0].GNSS.LatE7 != 370000000 {
		t.Fatalf("GT06 0xA0 Redact failed: %+v err=%v", frA0Red, err)
	}

	// 2. 0x27 4G Alarm with unprefixed 15B 4G LBS + 5B terminal status + 4B mileage
	c27 := make([]byte, 18+15+5+4)
	copy(c27[:18], hdr[:])
	binary.BigEndian.PutUint16(c27[18:20], 0x0136) // 1B MNC -> 15B LBS
	c27[18+15] = 0x46                              // ACC ON
	c27[18+15+1] = 0x04                            // batt 65%
	c27[18+15+2] = 0x03                            // gsm 3
	c27[18+15+3] = 0x01                            // SOS
	binary.BigEndian.PutUint32(c27[18+15+5:], 555666)
	pkt27 := buildTestGT06Frame(0x27, c27, 12)
	fr27, err := DecodeGT06(pkt27)
	if err != nil || len(fr27.Records) != 1 || fr27.Records[0].AlarmCode != 0x01 {
		t.Fatalf("GT06 0x27 failed: %+v err=%v", fr27, err)
	}

	// 3. 0x26 lbsLen == 9 with 9 LBS bytes FOLLOWING length byte (total len(content) == 33, statusStart == 28)
	c26 := make([]byte, 33)
	copy(c26[:18], hdr[:])
	c26[18] = 0x09 // 9 bytes follow c26[18] -> 18+1+9 = 28
	c26[28] = 0x46
	c26[29] = 0x05
	c26[30] = 0x04 // gsmSig (must NOT be read as alarmByte!)
	c26[31] = 0x09 // alarmByte = towing (must be read!)
	c26[32] = 0x02
	pkt26 := buildTestGT06Frame(0x26, c26, 13)
	fr26, err := DecodeGT06(pkt26)
	if err != nil || fr26.Records[0].AlarmCode != 0x09 || len(fr26.Records[0].Events) == 0 || fr26.Records[0].Events[0] != "towing" {
		t.Fatalf("GT06 0x26 lbsLen=9 (33B) misread offset: %+v err=%v", fr26, err)
	}

	// 4. Commands 0x80, 0x15, 0x21 (UTF-16BE) & Redact & no bogus AckHex
	c80 := append([]byte{byte(4 + len("APN,internet#")), 0, 0, 0, 1}, []byte("APN,internet#")...)
	c80 = append(c80, 0x00, 0x02)
	pkt80 := buildTestGT06Frame(0x80, c80, 14)
	fr80, err := DecodeGT06(pkt80)
	if err != nil || fr80.Command == nil || fr80.Command.Direction != "request" || fr80.Command.Text != "APN,internet#" || fr80.AckHex != "" {
		t.Fatalf("GT06 0x80 failed: %+v err=%v", fr80, err)
	}
	red80, err := Redact(pkt80, ProtoGT06)
	if err != nil || bytes.Contains(red80, []byte("APN,internet#")) {
		t.Fatalf("GT06 0x80 Redact leaked: %X err=%v", red80, err)
	}

	c15 := append([]byte{byte(4 + len("WHERE#")), 0, 0, 0, 1}, []byte("WHERE#")...)
	pkt15 := buildTestGT06Frame(0x15, c15, 15)
	fr15, err := DecodeGT06(pkt15)
	if err != nil || fr15.Command == nil || fr15.Command.Direction != "response" || fr15.Command.Text != "WHERE#" || fr15.AckHex != "" {
		t.Fatalf("GT06 0x15 failed: %+v err=%v", fr15, err)
	}

	u16 := utf16.Encode([]rune("OK:352093089123458"))
	c21 := []byte{0, 0, 0, 1, 0x02}
	for _, r := range u16 {
		c21 = append(c21, byte(r>>8), byte(r))
	}
	pkt21 := buildTestGT06Frame(0x21, c21, 16)
	fr21, err := DecodeGT06(pkt21)
	if err != nil || fr21.Command == nil || fr21.Command.Direction != "response" || fr21.Command.Text != "OK:352093089123458" || fr21.AckHex != "" {
		t.Fatalf("GT06 0x21 UTF-16BE failed: %+v err=%v", fr21, err)
	}
	red21, err := Redact(pkt21, ProtoGT06)
	if err != nil {
		t.Fatal(err)
	}
	if fr21Red, err := DecodeGT06(red21); err != nil || fr21Red.Command.Text != "REDACTED" {
		t.Fatalf("GT06 0x21 Redact failed: %+v err=%v", fr21Red, err)
	}

	// Concatenated two GT06 frames must fail Check/Redact rather than leaking frame 2
	concat := append(append([]byte(nil), pktA0...), pkt27...)
	if _, err := DecodeGT06(concat); err == nil {
		t.Fatalf("expected concatenated GT06 frames to fail exact length check")
	}
	if _, err := Redact(concat, ProtoGT06); err == nil {
		t.Fatalf("expected Redact on concatenated GT06 frames to fail")
	}
}

func TestNIT645QueclinkAndTeltonika(t *testing.T) {
	// 1. GV300 GTFRI with Mileage, HourMeter, ADC1=13.84, ADC2=0.00 -> Odometer IO:16 == 14281500 (NOT 1380!)
	gv300 := "+RESP:GTFRI,060100,350000000000006,secretPW,0,0,1,1,0.9,64.5,274,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,003C,00,14281.5,00120:00:00,13.84,0.00,98,420100,20261209201502,00A1$"
	fr, err := DecodeQueclink([]byte(gv300))
	if err != nil || len(fr.Records) != 1 {
		t.Fatalf("GV300 decode failed: %+v err=%v", fr, err)
	}
	var gotOdo, gotIgn, gotMov uint64 = 999, 999, 999
	for _, el := range fr.Records[0].IO {
		switch el.ID {
		case 16:
			gotOdo = el.UintVal
		case 239:
			gotIgn = el.UintVal
		case 240:
			gotMov = el.UintVal
		}
	}
	if gotOdo != 14281500 || gotIgn != 1 || gotMov != 1 {
		t.Fatalf("GV300 IO mismatch: odo=%d ign=%d mov=%d (IO=%+v)", gotOdo, gotIgn, gotMov, fr.Records[0].IO)
	}

	// 2. GL300 with empty Mileage and decimal CellID "0038" -> no false Odometer
	gl300 := "+RESP:GTFRI,060100,350000000000006,,0,0,1,1,0.9,64.5,274,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,0038,,00120:00:00,98,210100,20261209201502,00A2$"
	frGL, err := DecodeQueclink([]byte(gl300))
	if err != nil {
		t.Fatal(err)
	}
	for _, el := range frGL.Records[0].IO {
		if el.ID == 16 {
			t.Fatalf("unexpected false Odometer from CellID in GL300: %+v", el)
		}
	}

	// 3. 2-point GTFRI with 1 valid fix + 1 indoor no-fix -> emits 2 records!
	mixed := "+RESP:GTFRI,060100,350000000000006,myDevPass,0,0,1,2,0.9,55.0,90,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,003C,00,0,0.0,0,0.0,,,,0310,0410,1A2B,003C,00,14281.5,,98,210100,20261209201512,00A3$"
	frMix, err := DecodeQueclink([]byte(mixed))
	if err != nil || len(frMix.Records) != 2 {
		t.Fatalf("mixed 2-point GTFRI expected 2 records, got %+v err=%v", frMix, err)
	}
	if !frMix.Records[0].GNSS.FixValid || frMix.Records[1].GNSS.FixValid {
		t.Fatalf("unexpected fix_valid flags: rec0=%v rec1=%v", frMix.Records[0].GNSS.FixValid, frMix.Records[1].GNSS.FixValid)
	}
	redMix, err := Redact([]byte(mixed), ProtoQueclink)
	if err != nil || bytes.Contains(redMix, []byte("myDevPass")) {
		t.Fatalf("Queclink Redact leaked DeviceName/password: %s err=%v", string(redMix), err)
	}

	// 4. Multi-frame Queclink rejected
	if _, err := DecodeQueclink([]byte(gv300 + gl300)); err == nil {
		t.Fatalf("expected multi-frame Queclink error")
	}

	// 5. Teltonika negative signed fuel temperatures (IO:202, 204, 272, 275, 278, 281) & exact length check
	recs := []Record{{
		TimestampMs: 1796847300000,
		Priority:    1,
		EventIOID:   272,
		GNSS:        GNSSElement{LatE7: 374219983, LonE7: -1220840000, Satellites: 10},
		IO: []IOElement{
			{ID: 202, Size: 1, Signed: true, IntVal: -10},
			{ID: 204, Size: 1, Signed: true, IntVal: -5},
			{ID: 272, Size: 2, Signed: true, IntVal: -25},
			{ID: 275, Size: 2, Signed: true, IntVal: -15},
			{ID: 278, Size: 2, Signed: true, IntVal: -1},
			{ID: 281, Size: 2, Signed: true, IntVal: -40},
		},
	}}
	wire, err := EncodeTeltonikaCodec8E(recs)
	if err != nil {
		t.Fatal(err)
	}
	frT, err := DecodeTeltonika(wire)
	if err != nil {
		t.Fatal(err)
	}
	for _, el := range frT.Records[0].IO {
		if !el.Signed || el.IntVal >= 0 {
			t.Fatalf("expected negative signed IO %d, got %+v", el.ID, el)
		}
	}
	if _, err := DecodeTeltonika(append(append([]byte(nil), wire...), wire...)); err == nil {
		t.Fatalf("expected trailing Teltonika bytes to be rejected")
	}
}
