package frame

import (
	"bytes"
	"strings"
	"testing"
)

func addCommonSeeds(f *testing.F) {
	f.Add([]byte("000F333530303030303030303030303036"))
	f.Add([]byte("004100420109000F3335303030303030303030303030368E01000001A25C71EDA001B73B75C0164E24CF0012005A0C003700EF0001000100EF01000000000000000001"))
	f.Add([]byte("00000000000000398E01000001A25C71EDA001B73B75C0164E24CF001201120E004000EF0004000200EF0100F0010001004236100001001008831D20000000000100002790"))
	f.Add([]byte("787805010001D9DC0D0A"))
	f.Add([]byte("787826221A0C09140F00CC0403C5420D192320401D120136001A2B00003C0100000015CA840001452D0D0A"))
	f.Add([]byte("+RESP:GTFRI,060100,350000000000006,,0,0,1,1,0.9,64.5,274,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,003C,14281.0,,98,210100,20261209201502,00A1$"))
	f.Add([]byte("+ACK:GTHBD,060100,350000000000006,,20261209201502,001F$"))
	f.Add([]byte("830800139500012345670102010200646B19B6C46B19B6C4164E24CFB73B75C000000708000007080112000000000901000019"))
}

func FuzzDecodeInput(f *testing.F) {
	addCommonSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		wire, _ := NormalizeInput(data)
		_ = DetectProtocol(wire)
		_, _ = DecodeInput(data, "")
	})
}

func FuzzCheck(f *testing.F) {
	addCommonSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		rep, err := Check(data, "")
		if err == nil && rep != nil && rep.OK && !rep.CRCOK {
			t.Fatalf("Check().OK==true while CRCOK==false (proto=%s)", rep.Protocol)
		}
	})
}

func FuzzRedact(f *testing.F) {
	addCommonSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		rep, err := Check(data, "")
		if err != nil || rep == nil || !rep.OK {
			_, _ = Redact(data, "")
			return
		}
		red, rerr := Redact(data, "")
		if rerr != nil {
			t.Fatalf("Redact failed on Check.OK input (proto=%s): %v", rep.Protocol, rerr)
		}
		redRep, cerr := Check(red, "")
		if cerr != nil || !redRep.OK {
			t.Fatalf("Check(Redact) failed (proto=%s): err=%v rep=%+v", rep.Protocol, cerr, redRep)
		}
	})
}

func FuzzDecodeTeltonika(f *testing.F) {
	c8, _ := EncodeTeltonikaCodec8([]Record{{TimestampMs: 1796847300000, Priority: 1, EventIOID: 239, GNSS: GNSSElement{LatE7: 374219983, LonE7: -1220840000, Satellites: 10}, IO: []IOElement{{ID: 239, Size: 1, UintVal: 1}}}})
	c8e, _ := EncodeTeltonikaCodec8E([]Record{{TimestampMs: 1796847300000, Priority: 1, EventIOID: 239, GNSS: GNSSElement{LatE7: 374219983, LonE7: -1220840000, Satellites: 10}, IO: []IOElement{{ID: 25, Size: 2, Signed: true, IntVal: -1845}}}})
	c16, _ := EncodeTeltonikaCodec16([]Record{{TimestampMs: 1796847300000, Priority: 1, EventIOID: 239, GenerationID: 1, GNSS: GNSSElement{LatE7: 374219983, LonE7: -1220840000, Satellites: 10}, IO: []IOElement{{ID: 239, Size: 1, UintVal: 1}}}})
	f.Add(c8)
	f.Add(c8e)
	f.Add(c16)
	f.Add(BuildTeltonikaCodec12Command("getinfo"))
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, err := DecodeTeltonika(data)
		if err != nil || !fr.CRCOK || len(fr.Records) == 0 {
			return
		}
		if fr.CodecID == 0x8E {
			rebuilt, rerr := EncodeTeltonikaCodec8E(fr.Records)
			if rerr != nil {
				t.Fatalf("EncodeTeltonikaCodec8E roundtrip failed: %v", rerr)
			}
			fr2, derr := DecodeTeltonika(rebuilt)
			if derr != nil || !fr2.CRCOK || len(fr2.Records) != len(fr.Records) {
				t.Fatalf("DecodeTeltonika(rebuilt) mismatch: %+v err=%v", fr2, derr)
			}
		}
	})
}

func FuzzDecodeTeltonikaUDP(f *testing.F) {
	u, _ := EncodeTeltonikaUDP(0x0042, 0x09, SyntheticSafeIMEI, 0x8E, []Record{{TimestampMs: 1796847300000, Priority: 1, EventIOID: 239, GNSS: GNSSElement{LatE7: 374219983, LonE7: -1220840000, Satellites: 10}, IO: []IOElement{{ID: 239, Size: 1, UintVal: 1}}}})
	f.Add(u)
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, err := DecodeTeltonikaUDP(data)
		if err == nil && (fr.Command == nil || fr.Command.TypeByte != 0x06) && len(fr.AckHex) != 14 {
			t.Fatalf("unexpected Teltonika UDP ACK hex length: %q", fr.AckHex)
		}
	})
}

func FuzzDecodeQueclink(f *testing.F) {
	f.Add([]byte("+RESP:GTFRI,060100,350000000000006,,0,0,1,1,0.9,64.5,274,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,003C,14281.0,,98,210100,20261209201502,00A1$"))
	f.Add([]byte("+RESP:GTFRI,060100,352093089123458,,0,0,1,1,0,0.0,0,0.0,,,,0310,0410,1A2B,003C,00,14281.0,,85,21,20261209201502,0001$"))
	f.Add([]byte("+ACK:GTHBD,060100,350000000000006,,20261209201502,001F$"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeQueclink(data)
	})
}

func FuzzDecodeGT06(f *testing.F) {
	f.Add(BuildGT06ACK(0x01, 1))
	f.Add([]byte{0x78, 0x78, 0x0D, 0x01, 0x03, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x15, 0x4E, 0x0D, 0x0A})
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, err := DecodeGT06(data)
		if err == nil && fr.Command == nil && !strings.HasPrefix(fr.ReportType, "ACK_") {
			wantLen := 20
			if fr.GT06Proto == 0x8A {
				wantLen = 32
			}
			if len(fr.AckHex) != wantLen {
				t.Fatalf("unexpected GT06 ACK hex len: %q", fr.AckHex)
			}
		}
	})
}

func FuzzDecodeCalAmp(f *testing.F) {
	f.Add([]byte{0x83, 0x08, 0x03, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x01, 0x02, 0x01, 0x01, 0x00, 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeCalAmp(data)
	})
}

func FuzzValidateIMEI(f *testing.F) {
	f.Add("350000000000007")
	f.Add("013950001234567")
	f.Add("123456789012345")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ValidateIMEI(s)
	})
}

func FuzzIMEIBCDRoundTrip(f *testing.F) {
	f.Add("350000000000006")
	f.Add("013950001234567")
	f.Fuzz(func(t *testing.T, s string) {
		bcd, err := EncodeIMEIBCD(s)
		if err != nil {
			return
		}
		got, err := DecodeIMEIBCD(bcd)
		if err != nil || got != s {
			t.Fatalf("IMEI BCD roundtrip %q -> %x -> %q err=%v", s, bcd, got, err)
		}
	})
}

func FuzzParseDecimalScaled(f *testing.F) {
	f.Add("-122.0840000", 7)
	f.Add("0.0001234", 7)
	f.Fuzz(func(t *testing.T, s string, scale int) {
		if scale < 0 || scale > 12 {
			return
		}
		_, _ = ParseDecimalScaled(s, scale)
	})
}

func FuzzFormatParseDecimalRoundTrip(f *testing.F) {
	f.Add(int64(374219983), 7)
	f.Add(int64(-1220840000), 7)
	f.Add(int64(-5), 7)
	f.Fuzz(func(t *testing.T, val int64, dec int) {
		if dec < 0 || dec > 10 {
			return
		}
		// Avoid int64 min overflow or values outside ParseDecimalScaled ceiling (2^62).
		if val < -(1<<58) || val > (1<<58) {
			return
		}
		formatted := FormatScaled(val, dec)
		parsed, err := ParseDecimalScaled(formatted, dec)
		if err != nil || parsed != val {
			t.Fatalf("Format/ParseScaled(%d, %d) -> %q -> %d err=%v", val, dec, formatted, parsed, err)
		}
	})
}

func FuzzCRC16IBM(f *testing.F) {
	f.Add([]byte("123456789"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = CRC16IBM(data)
	})
}

func FuzzCRCITU(f *testing.F) {
	f.Add([]byte{0x05, 0x01, 0x00, 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = CRCITU(data)
	})
}

var _ = bytes.Contains
