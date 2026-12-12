package frame

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func bitwiseCRC16IBM(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0xA001
			} else {
				crc >>= 1
			}
		}
	}
	return crc
}

func bitwiseCRCITU(data []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, b := range data {
		crc ^= uint16(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0x8408
			} else {
				crc >>= 1
			}
		}
	}
	return crc ^ 0xFFFF
}

func TestCRC16TablesMatchBitwiseReference(t *testing.T) {
	if got := CRC16IBM(nil); got != bitwiseCRC16IBM(nil) {
		t.Fatalf("CRC16IBM(nil) = 0x%04X, want 0x%04X", got, bitwiseCRC16IBM(nil))
	}
	if got := CRCITU(nil); got != bitwiseCRCITU(nil) {
		t.Fatalf("CRCITU(nil) = 0x%04X, want 0x%04X", got, bitwiseCRCITU(nil))
	}

	var single [1]byte
	for i := 0; i < 256; i++ {
		single[0] = byte(i)
		if got, want := CRC16IBM(single[:]), bitwiseCRC16IBM(single[:]); got != want {
			t.Fatalf("CRC16IBM([%02X]) = 0x%04X, want 0x%04X", i, got, want)
		}
		if got, want := CRCITU(single[:]), bitwiseCRCITU(single[:]); got != want {
			t.Fatalf("CRCITU([%02X]) = 0x%04X, want 0x%04X", i, got, want)
		}
	}

	if got := CRC16IBM([]byte("123456789")); got != 0xBB3D {
		t.Fatalf("CRC16IBM(123456789) = 0x%04X, want 0xBB3D", got)
	}
	if got := CRCITU([]byte("123456789")); got != 0x906E {
		t.Fatalf("CRCITU(123456789) = 0x%04X, want 0x906E", got)
	}

	buf := make([]byte, 513)
	for i := range buf {
		buf[i] = byte((i*31 + 7) & 0xFF)
		if i < 64 || i%37 == 0 {
			slice := buf[:i+1]
			if got, want := CRC16IBM(slice), bitwiseCRC16IBM(slice); got != want {
				t.Fatalf("CRC16IBM(len=%d) = 0x%04X, want 0x%04X", len(slice), got, want)
			}
			if got, want := CRCITU(slice), bitwiseCRCITU(slice); got != want {
				t.Fatalf("CRCITU(len=%d) = 0x%04X, want 0x%04X", len(slice), got, want)
			}
		}
	}
}

func TestFrameAckBytesAndJSONRedaction(t *testing.T) {
	rec := []Record{{
		TimestampMs: 1733800000000,
		Priority:    1,
		EventIOID:   239,
		GNSS:        GNSSElement{LatE7: 374219983, LonE7: -1220840000, Satellites: 10},
		IO:          []IOElement{{ID: 239, Size: 1, UintVal: 1}},
	}}

	tTCP, err := EncodeTeltonikaCodec8E(rec)
	if err != nil {
		t.Fatal(err)
	}
	frTCP, err := DecodeWire(tTCP, ProtoTeltonikaCodec8E)
	if err != nil {
		t.Fatal(err)
	}

	tUDP, err := EncodeTeltonikaUDP(0x0102, 0x05, SyntheticSafeIMEI, 0x8E, rec)
	if err != nil {
		t.Fatal(err)
	}
	frUDP, err := DecodeWire(tUDP, ProtoTeltonikaCodec8E)
	if err != nil {
		t.Fatal(err)
	}

	hs := make([]byte, 17)
	binary.BigEndian.PutUint16(hs[:2], 15)
	copy(hs[2:], []byte(SyntheticSafeIMEI))
	frHS, err := DecodeWire(hs, ProtoTeltonikaCodec8E)
	if err != nil {
		t.Fatal(err)
	}

	// GT06 login packet
	bcd, _ := EncodeIMEIBCD(SyntheticSafeIMEI)
	gt := append([]byte{0x78, 0x78, 0x0D, 0x01}, bcd...)
	gt = append(gt, 0x00, 0x01)
	crc := CRCITU(gt[2:])
	gt = append(gt, byte(crc>>8), byte(crc), 0x0D, 0x0A)
	frGT, err := DecodeWire(gt, ProtoGT06)
	if err != nil {
		t.Fatal(err)
	}

	ql := []byte("+RESP:GTFRI,060100," + SyntheticSafeIMEI + ",,0,0,1,1,0.9,64.5,274,18.0,-122.084000,37.421998,20261209201500,0310,0410,1A2B,003C,14281.0,,98,210100,20261209201502,00A1$")
	frQL, err := DecodeWire(ql, ProtoQueclink)
	if err != nil {
		t.Fatal(err)
	}

	cal := []byte{0x83, byte(len(SyntheticSafeIMEI))}
	cal = append(cal, []byte(SyntheticSafeIMEI)...)
	cal = append(cal, 0x01, 0x01, 0x01, 0x01, 0x00, 0x07)
	frCA, err := DecodeWire(cal, ProtoCalAmp)
	if err != nil {
		t.Fatal(err)
	}

	for name, fr := range map[string]*Frame{
		"teltonika_tcp": frTCP,
		"teltonika_udp": frUDP,
		"teltonika_hs":  frHS,
		"gt06":          frGT,
		"queclink":      frQL,
		"calamp":        frCA,
	} {
		var expected []byte
		if fr.AckASCII != "" {
			expected = []byte(fr.AckASCII)
		} else {
			expected, err = hex.DecodeString(fr.AckHex)
			if err != nil {
				t.Fatalf("%s invalid AckHex %q: %v", name, fr.AckHex, err)
			}
		}
		if len(expected) == 0 || !bytes.Equal(fr.AckBytes, expected) {
			t.Fatalf("%s AckBytes=%X, want %X", name, fr.AckBytes, expected)
		}
		rawJSON, err := json.Marshal(fr)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(rawJSON, []byte("AckBytes")) || bytes.Contains(rawJSON, []byte("ack_bytes")) {
			t.Fatalf("%s AckBytes leaked into JSON: %s", name, string(rawJSON))
		}
	}
}

func TestValidateIMEIFastPathAndFormatted(t *testing.T) {
	infoFast, err := ValidateIMEI(SyntheticSafeIMEI)
	if err != nil || !infoFast.Valid || infoFast.IMEI != SyntheticSafeIMEI {
		t.Fatalf("fast-path ValidateIMEI failed: %+v err=%v", infoFast, err)
	}
	formatted := " " + SyntheticSafeIMEI[:6] + "-" + SyntheticSafeIMEI[6:12] + " " + SyntheticSafeIMEI[12:] + " "
	infoFmt, err := ValidateIMEI(formatted)
	if err != nil || !infoFmt.Valid || infoFmt.IMEI != SyntheticSafeIMEI {
		t.Fatalf("formatted ValidateIMEI failed: %+v err=%v", infoFmt, err)
	}
	if _, err := ValidateIMEI("35000000000000X"); err == nil {
		t.Fatal("expected error for 15-byte IMEI containing non-digit")
	}
}
