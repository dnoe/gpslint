package frame

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

const SyntheticSafeIMEI = "350000000000006" // Valid Luhn Modulo-10 synthetic IMEI

const (
	syntheticLatE7 int32 = 370000000   // 37.0000000
	syntheticLonE7 int32 = -1220000000 // -122.0000000
)

func uint32FromInt32(v int32) uint32 {
	return uint32(v)
}

// Redact scrubs IMEI and GNSS coordinates from a valid packet while recomputing
// valid CRC-16/IBM or CRC-ITU checksums so Check(redacted) stays OK == true.
func Redact(raw []byte, hint Protocol) ([]byte, error) {
	wire, isHex := NormalizeInput(raw)
	if len(wire) == 0 {
		return nil, fmt.Errorf("empty packet input")
	}
	fr, err := DecodeInput(wire, hint)
	if err != nil {
		return nil, err
	}

	out := append([]byte(nil), wire...)

	switch fr.Protocol {
	case ProtoQueclink:
		s := string(out)
		if fr.IMEI != "" {
			s = strings.ReplaceAll(s, fr.IMEI, SyntheticSafeIMEI)
		}
		fields := strings.Split(strings.TrimSuffix(strings.TrimSpace(s), "$"), ",")
		for i := 7; i < len(fields)-1; i++ {
			f := strings.TrimSpace(fields[i])
			if len(f) == 14 && allDigits(f) && (strings.HasPrefix(f, "20") || strings.HasPrefix(f, "19")) {
				fields[i-2] = "-122.000000"
				fields[i-1] = "37.000000"
				break
			}
		}
		return []byte(strings.Join(fields, ",") + "$"), nil

	case ProtoTeltonikaCodec8, ProtoTeltonikaCodec8E, ProtoTeltonikaCodec16, ProtoTeltonikaCodec12:
		if fr.IsHandshakeOnly && len(out) >= 17 && out[0] == 0x00 && out[1] == 0x0F {
			copy(out[2:17], []byte(SyntheticSafeIMEI))
			if isHex {
				return []byte(strings.ToUpper(hex.EncodeToString(out))), nil
			}
			return out, nil
		}
		if fr.Protocol == ProtoTeltonikaCodec8E {
			for i := range fr.Records {
				fr.Records[i].GNSS.LatE7 = int64(syntheticLatE7)
				fr.Records[i].GNSS.LonE7 = int64(syntheticLonE7)
			}
			rebuilt, err := EncodeTeltonikaCodec8E(fr.Records)
			if err != nil {
				return nil, err
			}
			if isHex {
				return []byte(strings.ToUpper(hex.EncodeToString(rebuilt))), nil
			}
			return rebuilt, nil
		}
		// Generic mask for Codec 8 / 16 first record GPS bytes + recompute CRC-16/IBM.
		dataLen := int(binary.BigEndian.Uint32(out[4:8]))
		if len(fr.Records) > 0 && 8+dataLen <= len(out) {
			// Overwrite lon (8+11..8+15) and lat (8+15..8+19) on first record.
			binary.BigEndian.PutUint32(out[19:23], uint32FromInt32(syntheticLonE7))
			binary.BigEndian.PutUint32(out[23:27], uint32FromInt32(syntheticLatE7))
			crc := CRC16IBM(out[8 : 8+dataLen])
			binary.BigEndian.PutUint32(out[8+dataLen:8+dataLen+4], uint32(crc))
		}
		if isHex {
			return []byte(strings.ToUpper(hex.EncodeToString(out))), nil
		}
		return out, nil

	case ProtoGT06:
		lenFieldBytes := 1
		if out[0] == 0x79 {
			lenFieldBytes = 2
		}
		pktLen := int(out[2])
		if lenFieldBytes == 2 {
			pktLen = int(binary.BigEndian.Uint16(out[2:4]))
		}
		contentStart := 2 + lenFieldBytes + 1
		crcEnd := 2 + lenFieldBytes + pktLen - 2
		switch fr.GT06Proto {
		case 0x01:
			bcd, _ := EncodeIMEIBCD(SyntheticSafeIMEI)
			copy(out[contentStart:contentStart+8], bcd)
		case 0x12, 0x22, 0x16, 0x26:
			// 37.0000000 * 1_800_000 / 10_000_000 = 66600000 / 10 = 6660000 (0x03F83C00)
			// 122.0000000 * 1800000 / 10000000 = 219600000
			binary.BigEndian.PutUint32(out[contentStart+7:contentStart+11], 66600000)
			binary.BigEndian.PutUint32(out[contentStart+11:contentStart+15], 219600000)
			// Set North (bit 10) + West (bit 11) + GPS positioned (bit 12).
			cs := binary.BigEndian.Uint16(out[contentStart+16 : contentStart+18])
			cs |= (1 << 10) | (1 << 11) | (1 << 12)
			binary.BigEndian.PutUint16(out[contentStart+16:contentStart+18], cs)
		}
		crc := CRCITU(out[2:crcEnd])
		binary.BigEndian.PutUint16(out[crcEnd:crcEnd+2], crc)
		if isHex {
			return []byte(strings.ToUpper(hex.EncodeToString(out))), nil
		}
		return out, nil

	case ProtoCalAmp:
		if (out[0] & 0x01) != 0 {
			idLen := int(out[1])
			bcd, _ := EncodeIMEIBCD(SyntheticSafeIMEI)
			if idLen == 8 && len(out) >= 2+8 {
				copy(out[2:10], bcd)
			}
		}
		if fr.ReportType == "LMDirect_Type2" {
			// Skip options to message header
			pos := 1
			for _, flag := range []byte{0x01, 0x02, 0x04, 0x08, 0x10, 0x20} {
				if out[0]&flag != 0 && pos < len(out) {
					pos += 1 + int(out[pos])
				}
			}
			pos += 4
			if pos+16 <= len(out) {
				binary.BigEndian.PutUint32(out[pos+8:pos+12], uint32FromInt32(syntheticLatE7))
				binary.BigEndian.PutUint32(out[pos+12:pos+16], uint32FromInt32(syntheticLonE7))
			}
		}
		if isHex {
			return []byte(strings.ToUpper(hex.EncodeToString(out))), nil
		}
		return out, nil

	default:
		return nil, fmt.Errorf("cannot redact unsupported protocol %s", fr.Protocol)
	}
}
