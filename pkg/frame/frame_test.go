package frame

import (
	"encoding/binary"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoFloatsInCorePackages(t *testing.T) {
	dirs := []string{".", "../dict"}
	fset := token.NewFileSet()
	for _, dir := range dirs {
		matches, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range matches {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				ident, ok := n.(*ast.Ident)
				if ok && (ident.Name == "float32" || ident.Name == "float64") {
					pos := fset.Position(ident.Pos())
					t.Errorf("floating-point type %s forbidden in %s:%d", ident.Name, path, pos.Line)
				}
				return true
			})
		}
	}
}

func TestFormatE7AndParseDecimal(t *testing.T) {
	cases := []struct {
		e7   int64
		want string
	}{
		{0, "0.0000000"},
		{374219983, "37.4219983"},
		{-1220840000, "-122.0840000"},
		{-1234, "-0.0001234"},
		{5, "0.0000005"},
	}
	for _, tc := range cases {
		if got := FormatE7(tc.e7); got != tc.want {
			t.Fatalf("FormatE7(%d) = %q, want %q", tc.e7, got, tc.want)
		}
		parsed, err := ParseDecimalScaled(tc.want, 7)
		if err != nil {
			t.Fatalf("ParseDecimalScaled(%q): %v", tc.want, err)
		}
		if parsed != tc.e7 {
			t.Fatalf("roundtrip %q = %d, want %d", tc.want, parsed, tc.e7)
		}
	}
}

func TestIMEIValidationAndBCD(t *testing.T) {
	info, err := ValidateIMEI("352093089123454")
	if err != nil {
		t.Fatal(err)
	}
	// Compute actual check digit for 35209308912345:
	cd, err := ComputeIMEICheckDigit("35209308912345")
	if err != nil {
		t.Fatal(err)
	}
	validIMEI := "35209308912345" + string(cd)
	info, err = ValidateIMEI(validIMEI)
	if err != nil || !info.Valid {
		t.Fatalf("expected valid IMEI %s, got %+v err=%v", validIMEI, info, err)
	}
	bcd, err := EncodeIMEIBCD(validIMEI)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeIMEIBCD(bcd)
	if err != nil || dec != validIMEI {
		t.Fatalf("DecodeIMEIBCD got %q want %q err=%v", dec, validIMEI, err)
	}
	// Corrupt last digit -> invalid
	badCD := byte('0' + ((cd - '0' + 1) % 10))
	bad, err := ValidateIMEI("35209308912345" + string(badCD))
	if err != nil || bad.Valid {
		t.Fatalf("expected Luhn failure, got %+v", bad)
	}
}

func TestCRC16IBMAndCRCITU(t *testing.T) {
	if got := CRC16IBM([]byte("123456789")); got != 0xBB3D {
		t.Fatalf("CRC16IBM(\"123456789\") = 0x%04X, want 0xBB3D", got)
	}
	// GT06 known ACK test: 78 78 05 01 00 01 D9 DC 0D 0A
	ack := BuildGT06ACK(0x01, 1)
	if strings.ToUpper(hex.EncodeToString(ack)) != "787805010001D9DC0D0A" {
		t.Fatalf("GT06 ACK mismatch: %X", ack)
	}
}

func TestTeltonikaEncodeDecodeRedact(t *testing.T) {
	recs := []Record{{
		TimestampMs: 1796847300000,
		Priority:    1,
		EventIOID:   239,
		GNSS: GNSSElement{
			LatE7:       374219983,
			LonE7:       -1220840000,
			AltitudeM:   18,
			HeadingDeg:  274,
			SpeedKmhX10: 640,
			Satellites:  14,
		},
		IO: []IOElement{
			{ID: 239, Size: 1, UintVal: 1, IntVal: 1},
			{ID: 240, Size: 1, UintVal: 1, IntVal: 1},
			{ID: 66, Size: 2, UintVal: 13840, IntVal: 13840},
			{ID: 16, Size: 4, UintVal: 142810400, IntVal: 142810400},
			{ID: 25, Size: 2, UintVal: uint64(0xFFFF & -1845), IntVal: -1845},
		},
	}}
	wire, err := EncodeTeltonikaCodec8E(recs)
	if err != nil {
		t.Fatal(err)
	}
	fr, err := DecodeTeltonika(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !fr.CRCOK || len(fr.Records) != 1 || fr.AckHex != "00000001" {
		t.Fatalf("unexpected decoded Teltonika frame: %+v", fr)
	}
	if fr.Records[0].GNSS.LatE7 != 374219983 || fr.Records[0].IO[3].IntVal != -1845 {
		t.Fatalf("unexpected values: %+v", fr.Records[0])
	}

	redacted, err := Redact(wire, ProtoTeltonikaCodec8E)
	if err != nil {
		t.Fatal(err)
	}
	chk, err := Check(redacted, ProtoTeltonikaCodec8E)
	if err != nil || !chk.OK {
		t.Fatalf("Check(redacted) failed: %+v err=%v", chk, err)
	}
	frRed, err := DecodeTeltonika(redacted)
	if err != nil || frRed.Records[0].GNSS.LatE7 != int64(syntheticLatE7) {
		t.Fatalf("expected synthetic lat, got %+v err=%v", frRed, err)
	}
}

func TestTeltonikaCodec12Command(t *testing.T) {
	pkt := BuildTeltonikaCodec12Command("getinfo")
	fr, err := DecodeTeltonika(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if !fr.CRCOK || fr.Command == nil || fr.Command.Text != "getinfo" || fr.Command.Direction != "request" {
		t.Fatalf("codec 12 decode failed: %+v", fr)
	}
}

func TestQueclinkGTFRIAndSACK(t *testing.T) {
	pkt := "+RESP:GTFRI,060100,350000000000006,,0,0,1,1,0.9,64.5,274,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,003C,14281.0,,98,210100,20261209201502,00A1$"
	fr, err := DecodeQueclink([]byte(pkt))
	if err != nil {
		t.Fatal(err)
	}
	if fr.IMEI != "350000000000006" || fr.AckASCII != "+SACK:00A1$" || len(fr.Records) != 1 {
		t.Fatalf("unexpected Queclink decode: %+v", fr)
	}
	if fr.Records[0].GNSS.LatE7 != 374219980 || fr.Records[0].GNSS.LonE7 != -1220840000 {
		t.Fatalf("unexpected GNSS: %+v", fr.Records[0].GNSS)
	}
}

func TestGT06LoginAndLocation(t *testing.T) {
	bcd, _ := EncodeIMEIBCD("350000000000006")
	login := make([]byte, 18)
	login[0], login[1] = 0x78, 0x78
	login[2] = 0x0D // len: proto(1)+imei(8)+serial(2)+crc(2) = 13
	login[3] = 0x01
	copy(login[4:12], bcd)
	binary.BigEndian.PutUint16(login[12:14], 0x0001)
	crc := CRCITU(login[2:14])
	binary.BigEndian.PutUint16(login[14:16], crc)
	login[16], login[17] = 0x0D, 0x0A

	fr, err := DecodeGT06(login)
	if err != nil {
		t.Fatal(err)
	}
	if !fr.CRCOK || fr.IMEI != "350000000000006" || !fr.IsHandshakeOnly {
		t.Fatalf("unexpected GT06 login: %+v", fr)
	}
}

func TestCalAmpEventAndACK(t *testing.T) {
	bcd, _ := EncodeIMEIBCD("350000000000006")
	pkt := make([]byte, 0, 50)
	pkt = append(pkt, 0x83) // mobile ID + mobile ID type
	pkt = append(pkt, 0x08)
	pkt = append(pkt, bcd...)
	pkt = append(pkt, 0x01, 0x02)             // mobile ID type len=1 val=2 (IMEI)
	pkt = append(pkt, 0x01, 0x02, 0x00, 0x2A) // service=1 (ack req), msg=2 (Event), seq=42
	var ev [34]byte
	binary.BigEndian.PutUint32(ev[0:4], 1796847300)
	binary.BigEndian.PutUint32(ev[4:8], 1796847300)
	binary.BigEndian.PutUint32(ev[8:12], uint32(int32(374219983)))
	negLon := int32(-1220840000)
	binary.BigEndian.PutUint32(ev[12:16], uint32(negLon))
	binary.BigEndian.PutUint32(ev[16:20], 1800) // 18m
	binary.BigEndian.PutUint32(ev[20:24], 1800) // 1800 cm/s = 64.8 km/h -> 648
	binary.BigEndian.PutUint16(ev[24:26], 274)
	ev[26] = 12
	ev[27] = 0x00
	ev[32] = 7
	pkt = append(pkt, ev[:]...)

	fr, err := DecodeCalAmp(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if fr.IMEI != "350000000000006" || fr.AckHex == "" || len(fr.Records) != 1 {
		t.Fatalf("unexpected CalAmp decode: %+v", fr)
	}
	if fr.Records[0].GNSS.SpeedKmhX10 != 648 || fr.Records[0].GNSS.AltitudeM != 18 {
		t.Fatalf("unexpected CalAmp GNSS: %+v", fr.Records[0].GNSS)
	}
}

func TestTeltonikaUDPUnsignedTotalIOAndRedact(t *testing.T) {
	// Unsigned IO:81=135 (0x87), IO:205=39467 (0x9A2B), signed IO:25=-1845 via IntVal without UintVal mask
	recs := []Record{
		{
			TimestampMs: 1796847300000,
			Priority:    1,
			EventIOID:   81,
			GNSS:        GNSSElement{LatE7: 374219983, LonE7: -1220840000, AltitudeM: 18, HeadingDeg: 90, SpeedKmhX10: 550, Satellites: 12},
			IO: []IOElement{
				{ID: 81, Size: 1, UintVal: 135},
				{ID: 205, Size: 2, UintVal: 0x9A2B},
				{ID: 25, Size: 2, Signed: true, IntVal: -1845},
				{ID: 256, BytesHex: "314847434D383236333341303034333532"},
			},
		},
		{
			TimestampMs: 1796847305000,
			Priority:    1,
			EventIOID:   239,
			GNSS:        GNSSElement{LatE7: 407127750, LonE7: -740060000, AltitudeM: 10, HeadingDeg: 180, SpeedKmhX10: 300, Satellites: 10},
			IO: []IOElement{
				{ID: 239, Size: 1, UintVal: 1},
				{ID: 78, Size: 8, UintVal: 0x1122334455667788},
			},
		},
	}

	udpPkt, err := EncodeTeltonikaUDP(0xCAFE, 0x07, SyntheticSafeIMEI, 0x8E, recs)
	if err != nil {
		t.Fatal(err)
	}
	fr, err := DecodeInput(udpPkt, "")
	if err != nil || !fr.CRCOK || fr.IMEI != SyntheticSafeIMEI || len(fr.Records) != 2 {
		t.Fatalf("DecodeInput UDP failed: %+v err=%v", fr, err)
	}
	if fr.AckHex != "0005CAFE010702" {
		t.Fatalf("unexpected UDP ACK: %s", fr.AckHex)
	}
	var gotSpeed, gotCell, gotTemp int64
	for _, el := range fr.Records[0].IO {
		switch el.ID {
		case 81:
			gotSpeed = el.IntVal
		case 205:
			gotCell = el.IntVal
		case 25:
			gotTemp = el.IntVal
		}
	}
	if gotSpeed != 135 || gotCell != 39467 || gotTemp != -1845 {
		t.Fatalf("IO decode mismatch: speed=%d cell=%d temp=%d", gotSpeed, gotCell, gotTemp)
	}

	// Corrupt totalIO in a Codec 8E frame -> must fail DecodeTeltonika
	c8e, err := EncodeTeltonikaCodec8E(recs)
	if err != nil {
		t.Fatal(err)
	}
	// record[0] total_io is at offset 8 + 2 + 24 + 2 = 36..38
	badTotal := append([]byte(nil), c8e...)
	binary.BigEndian.PutUint16(badTotal[36:38], 99)
	if _, err := DecodeTeltonika(badTotal); err == nil {
		t.Fatalf("expected total_io mismatch error")
	}

	// Codec 8 multi-record Redact must mask ALL records and iButton/ICCID IOs
	c8Recs := []Record{
		{
			TimestampMs: 1796847300000, Priority: 1, EventIOID: 239,
			GNSS: GNSSElement{LatE7: 374219983, LonE7: -1220840000, Satellites: 10},
			IO:   []IOElement{{ID: 239, Size: 1, UintVal: 1}, {ID: 78, Size: 8, UintVal: 0xAABBCCDDEEFF0011}},
		},
		{
			TimestampMs: 1796847305000, Priority: 1, EventIOID: 239,
			GNSS: GNSSElement{LatE7: 515073510, LonE7: -1277580, Satellites: 11},
			IO:   []IOElement{{ID: 239, Size: 1, UintVal: 1}},
		},
	}
	c8Wire, err := EncodeTeltonikaCodec8(c8Recs)
	if err != nil {
		t.Fatal(err)
	}
	c8Red, err := Redact(c8Wire, "")
	if err != nil {
		t.Fatal(err)
	}
	frRed, err := DecodeTeltonika(c8Red)
	if err != nil || !frRed.CRCOK || len(frRed.Records) != 2 {
		t.Fatalf("DecodeTeltonika(redacted Codec 8) failed: %+v err=%v", frRed, err)
	}
	if frRed.Records[1].GNSS.LatE7 != int64(syntheticLatE7) {
		t.Fatalf("record[1] leaked coordinate: %d", frRed.Records[1].GNSS.LatE7)
	}
	for _, el := range frRed.Records[0].IO {
		if el.ID == 78 && el.UintVal != 0 {
			t.Fatalf("iButton IO:78 leaked after Redact: %x", el.UintVal)
		}
	}

	// Codec 12 response (0x06) should NOT emit 4B AVL ACK and should redact text
	c12Resp := BuildTeltonikaCodec12Frame(0x06, "FW:03.29.00 IMEI:352093089123458")
	frC12, err := DecodeTeltonika(c12Resp)
	if err != nil || frC12.Command == nil || frC12.Command.Direction != "response" || frC12.AckHex != "" {
		t.Fatalf("unexpected Codec 12 response: %+v err=%v", frC12, err)
	}
	c12Red, err := Redact(c12Resp, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(c12Red), "352093089123458") {
		t.Fatalf("Codec 12 text leaked after Redact")
	}
}

func TestQueclinkHeartbeatNoFixMultiFixAndRedact(t *testing.T) {
	hb := "+ACK:GTHBD,060100,350000000000006,,20261209201502,001F$"
	frHB, err := DecodeQueclink([]byte(hb))
	if err != nil || !frHB.IsHeartbeat || frHB.AckASCII != "+SACK:GTHBD,060100,001F$" {
		t.Fatalf("unexpected GTHBD decode: %+v err=%v", frHB, err)
	}

	noFix := "+RESP:GTFRI,060100,352093089123458,,0,0,1,1,0,0.0,0,0.0,,,,0310,0410,1A2B,003C,00,14281.0,,85,21,20261209201502,0001$"
	frNF, err := DecodeQueclink([]byte(noFix))
	if err != nil || len(frNF.Records) != 1 {
		t.Fatalf("no-fix decode failed: %+v err=%v", frNF, err)
	}
	if frNF.Records[0].GNSS.FixValid || frNF.Records[0].GNSS.LatE7 != 0 || frNF.Records[0].GNSS.LonE7 != 0 {
		t.Fatalf("indoor no-fix fabricated coordinates: %+v", frNF.Records[0].GNSS)
	}
	redNF, err := Redact([]byte(noFix), ProtoQueclink)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(redNF), ",,85,21,20261209201502,0001$") {
		t.Fatalf("Redact corrupted no-fix battery/status fields: %s", string(redNF))
	}

	multi := "+RESP:GTFRI,060100,350000000000006,,0,0,1,2,0.9,55.0,90,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,003C,00,1.1,60.0,95,20.0,-122.085000,37.423000,20261209201510,0310,0410,1A2B,003C,00,14281.5,,98,210100,20261209201512,00A2$"
	frM, err := DecodeQueclink([]byte(multi))
	if err != nil || len(frM.Records) != 2 {
		t.Fatalf("multi-fix decode expected 2 records, got %d err=%v", len(frM.Records), err)
	}
	if frM.Records[1].GNSS.LatE7 != 374230000 {
		t.Fatalf("unexpected 2nd fix lat: %d", frM.Records[1].GNSS.LatE7)
	}
	redM, err := Redact([]byte(multi), ProtoQueclink)
	if err != nil {
		t.Fatal(err)
	}
	frRedM, err := DecodeQueclink(redM)
	if err != nil || len(frRedM.Records) != 2 || frRedM.Records[1].GNSS.LatE7 != int64(syntheticLatE7) {
		t.Fatalf("2nd fix coordinate leaked after Redact: %+v", frRedM)
	}
}

func TestCalAmpEdgeCasesAndGT06Extended(t *testing.T) {
	// CalAmp leading-zero IMEI (013950001234567 -> BCD 0013950001234567), FixStatus=0x08 (invalid), EventCode=0x19 at pos+37
	bcd0, err := EncodeIMEIBCD("013950001234567")
	if err != nil {
		t.Fatal(err)
	}
	pkt := make([]byte, 0, 56)
	pkt = append(pkt, 0x83, 0x08)
	pkt = append(pkt, bcd0...)
	pkt = append(pkt, 0x01, 0x02)
	pkt = append(pkt, 0x01, 0x02, 0x00, 0x64)
	var ev [38]byte
	binary.BigEndian.PutUint32(ev[0:4], 1796847300)
	binary.BigEndian.PutUint32(ev[4:8], 1796847300)
	binary.BigEndian.PutUint32(ev[8:12], uint32(int32(374219983)))
	binary.BigEndian.PutUint32(ev[12:16], uint32FromInt32(-1220840000))
	binary.BigEndian.PutUint16(ev[24:26], 180)
	ev[27] = 0x08 // Invalid Fix bit
	ev[32] = 0x12 // Comm State (must NOT be used as EventCode)
	ev[33] = 11   // HDOP*10
	ev[34] = 0x01 // Ignition on
	ev[37] = 0x19 // Real EventCode
	pkt = append(pkt, ev[:]...)

	frCA, err := DecodeCalAmp(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if frCA.IMEI != "013950001234567" {
		t.Fatalf("CalAmp leading-zero IMEI lost: %q", frCA.IMEI)
	}
	if frCA.Records[0].GNSS.FixValid {
		t.Fatalf("expected FixValid=false for FixStatus=0x08")
	}
	if frCA.Records[0].AlarmCode != 0x19 || frCA.Records[0].GNSS.HDOPX10 != 11 {
		t.Fatalf("unexpected CalAmp EventCode/HDOP: %+v", frCA.Records[0])
	}

	// GT06 0x22 with LBS + ACC + Mileage + 0x26 LBS-relative Overspeed alarm + bad date rejection
	c22 := make([]byte, 33)
	c22[0], c22[1], c22[2], c22[3], c22[4], c22[5] = 26, 12, 9, 20, 15, 0
	c22[6] = 0xCC
	binary.BigEndian.PutUint32(c22[7:11], 67355970)
	binary.BigEndian.PutUint32(c22[11:15], 219751200)
	c22[15] = 80
	binary.BigEndian.PutUint16(c22[16:18], (1<<12)|(1<<11)|(1<<10)|90)
	c22[26] = 0x01 // ACC ON
	binary.BigEndian.PutUint32(c22[29:33], 987654)
	pktLen := 1 + len(c22) + 4
	gt22 := make([]byte, 2+1+pktLen+2)
	gt22[0], gt22[1], gt22[2], gt22[3] = 0x78, 0x78, byte(pktLen), 0x22
	copy(gt22[4:4+len(c22)], c22)
	binary.BigEndian.PutUint16(gt22[4+len(c22):6+len(c22)], 12)
	ce := 6 + len(c22)
	binary.BigEndian.PutUint16(gt22[ce:ce+2], CRCITU(gt22[2:ce]))
	gt22[ce+2], gt22[ce+3] = 0x0D, 0x0A

	fr22, err := DecodeGT06(gt22)
	if err != nil {
		t.Fatal(err)
	}
	if len(fr22.Records[0].IO) < 2 || fr22.Records[0].IO[0].UintVal != 1 || fr22.Records[0].IO[1].UintVal != 987654 {
		t.Fatalf("GT06 0x22 ACC/mileage decode failed: %+v", fr22.Records[0].IO)
	}

	// GT06 0x26 with 9-byte LBS block + explicit Overspeed (0x06) + invalid date check
	c26 := make([]byte, 32)
	copy(c26[:18], c22[:18])
	c26[18] = 0x09 // LBS length including length byte
	c26[27] = 0x46 // TermInfo (ACC ON)
	c26[28] = 0x05 // Voltage level 5 -> 85%
	c26[29] = 0x04 // GSM 4
	c26[30] = 0x06 // Explicit Overspeed alarm
	c26[31] = 0x02
	pktLen26 := 1 + len(c26) + 4
	gt26 := make([]byte, 2+1+pktLen26+2)
	gt26[0], gt26[1], gt26[2], gt26[3] = 0x78, 0x78, byte(pktLen26), 0x26
	copy(gt26[4:4+len(c26)], c26)
	binary.BigEndian.PutUint16(gt26[4+len(c26):6+len(c26)], 13)
	ce26 := 6 + len(c26)
	binary.BigEndian.PutUint16(gt26[ce26:ce26+2], CRCITU(gt26[2:ce26]))
	gt26[ce26+2], gt26[ce26+3] = 0x0D, 0x0A

	fr26, err := DecodeGT06(gt26)
	if err != nil || fr26.Records[0].AlarmCode != 0x06 || len(fr26.Records[0].Events) == 0 || fr26.Records[0].Events[0] != "overspeed" {
		t.Fatalf("GT06 0x26 LBS-relative alarm failed: %+v err=%v", fr26, err)
	}

	// Invalid calendar byte must fail
	badDate := append([]byte(nil), gt22...)
	badDate[5] = 0xFF // month = 255
	ceBad := 6 + len(c22)
	binary.BigEndian.PutUint16(badDate[ceBad:ceBad+2], CRCITU(badDate[2:ceBad]))
	if _, err := DecodeGT06(badDate); err == nil {
		t.Fatalf("expected invalid GT06 date error")
	}

	// Non-zero leading nibble BCD IMEI must fail
	if _, err := DecodeIMEIBCD([]byte{0x13, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x60}); err == nil {
		t.Fatalf("expected non-zero leading BCD nibble rejection")
	}
}

func TestTeltonikaOverflowAndFormatScaledBounds(t *testing.T) {
	// 32-bit addition overflow regression: 0x7FFFFFF5 + 12 wraps to a small positive/negative int32.
	pkt := make([]byte, 16)
	binary.BigEndian.PutUint32(pkt[4:8], 0x7FFFFFF5)
	if _, err := DecodeTeltonika(pkt); err == nil {
		t.Fatalf("expected DecodeTeltonika error for overflowing data_field_length")
	}

	// Codec 12 command length near int32 max must be rejected cleanly without overflow.
	c12 := make([]byte, 20)
	binary.BigEndian.PutUint32(c12[4:8], 8) // dataLen = 8
	c12[8] = 0x0C                           // Codec 12
	c12[9] = 0x01                           // num1 = 1
	c12[10] = 0x05                          // request
	binary.BigEndian.PutUint32(c12[11:15], 0x7FFFFFFF)
	c12[15] = 0x01 // num2 = 1
	if _, err := DecodeTeltonika(c12); err == nil {
		t.Fatalf("expected DecodeTeltonika error for overflowing codec 12 cmdLen")
	}

	// FormatScaled must not divide by zero for decimals >= 64 or overflow on math.MinInt64.
	if got := FormatScaled(5, 64); got != "0."+strings.Repeat("0", 63)+"5" {
		t.Fatalf("FormatScaled(5, 64) = %q", got)
	}
	if got := FormatScaled(-9223372036854775808, 19); got != "-0.9223372036854775808" {
		t.Fatalf("FormatScaled(MinInt64, 19) = %q", got)
	}
	if got := FormatScaled(42, 1000000); got != "0."+strings.Repeat("0", 126)+"42" {
		t.Fatalf("FormatScaled(42, 1000000) unexpected len=%d", len(got))
	}

	// Mode A truncated TCP length-prefixed header must report declared frameLen and headerPrefixLen=2.
	fl, pl, needMore, err := CalAmpFrameLen([]byte{0x7F, 0xFF, 0x80, 0x01})
	if err != nil || !needMore || fl != 0x7FFF || pl != 2 {
		t.Fatalf("CalAmpFrameLen truncated Mode A = (%d, %d, %v, %v), want (32767, 2, true, nil)", fl, pl, needMore, err)
	}
}
