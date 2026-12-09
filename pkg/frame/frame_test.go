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
