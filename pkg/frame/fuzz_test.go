package frame

import "testing"

func FuzzDecodeInput(f *testing.F) {
	f.Add([]byte("000F333530303030303030303030303036"))
	f.Add([]byte("787805010001D9DC0D0A"))
	f.Add([]byte("+RESP:GTFRI,060100,350000000000006,,0,0,1,1,0.9,64.5,274,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,003C,14281.0,,98,210100,20261209201502,00A1$"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeInput(data, "")
	})
}

func FuzzCheck(f *testing.F) {
	f.Add([]byte("787805010001D9DC0D0A"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Check(data, "")
	})
}

func FuzzRedact(f *testing.F) {
	f.Add([]byte("+RESP:GTFRI,060100,350000000000007,,0,0,1,1,0.9,64.5,274,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,003C,14281.0,,98,210100,20261209201502,00A1$"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Redact(data, "")
	})
}

func FuzzValidateIMEI(f *testing.F) {
	f.Add("350000000000007")
	f.Add("123456789012345")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ValidateIMEI(s)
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
