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

func scrubTeltonikaRecords(records []Record) {
	for i := range records {
		records[i].GNSS.LatE7 = int64(syntheticLatE7)
		records[i].GNSS.LonE7 = int64(syntheticLonE7)
		for j := range records[i].IO {
			el := &records[i].IO[j]
			switch el.ID {
			case 11, 14, 78, 207, 238: // ICCID1/2, iButton, RFID, User ID
				el.UintVal = 0
				el.IntVal = 0
			case 256, 385, 387: // VIN, BLE Beacon MACs, ISO6709 Coordinates
				if el.BytesHex != "" {
					el.BytesHex = strings.Repeat("0", len(el.BytesHex))
				}
			}
		}
	}
}

func encodeMaybeHex(wire []byte, asHex bool) []byte {
	if asHex {
		return []byte(strings.ToUpper(hex.EncodeToString(wire)))
	}
	return wire
}

// Redact scrubs IMEI, identifiers, command text, and GNSS coordinates from a valid packet
// while recomputing valid CRC-16/IBM or CRC-ITU checksums so Check(redacted) stays OK == true.
func Redact(raw []byte, hint Protocol) ([]byte, error) {
	wire, isHex := NormalizeInput(raw)
	if len(wire) == 0 {
		return nil, fmt.Errorf("empty packet input")
	}
	fr, err := decodeWire(wire, hint)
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
		for i := 7; i < len(fields)-2; i++ {
			if _, _, _, ok := isQueclinkGNSSTupleAt(fields, i); ok {
				fields[i-2] = "-122.000000"
				fields[i-1] = "37.000000"
				i += 4
			}
		}
		red := []byte(strings.Join(fields, ",") + "$")
		return encodeMaybeHex(red, isHex), nil

	case ProtoTeltonikaCodec8, ProtoTeltonikaCodec8E, ProtoTeltonikaCodec16, ProtoTeltonikaCodec12:
		if fr.IsHandshakeOnly && len(out) >= 17 && out[0] == 0x00 && out[1] == 0x0F {
			copy(out[2:17], []byte(SyntheticSafeIMEI))
			return encodeMaybeHex(out, isHex), nil
		}
		if fr.CodecID == 0x0C && fr.Command != nil {
			rebuilt := BuildTeltonikaCodec12Frame(fr.Command.TypeByte, "REDACTED")
			return encodeMaybeHex(rebuilt, isHex), nil
		}
		scrubTeltonikaRecords(fr.Records)
		if isTeltonikaUDPLike(out) {
			rebuilt, err := EncodeTeltonikaUDP(fr.UDPPacketID, fr.UDPAVLPktID, SyntheticSafeIMEI, fr.CodecID, fr.Records)
			if err != nil {
				return nil, err
			}
			return encodeMaybeHex(rebuilt, isHex), nil
		}
		body, err := encodeTeltonikaAVLBody(fr.CodecID, fr.Records)
		if err != nil {
			return nil, err
		}
		return encodeMaybeHex(wrapTeltonikaTCP(body), isHex), nil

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
			binary.BigEndian.PutUint32(out[contentStart+7:contentStart+11], 66600000)
			binary.BigEndian.PutUint32(out[contentStart+11:contentStart+15], 219600000)
			// Set North (bit 10) + West (bit 11) + GPS positioned (bit 12).
			cs := binary.BigEndian.Uint16(out[contentStart+16 : contentStart+18])
			cs |= (1 << 10) | (1 << 11) | (1 << 12)
			binary.BigEndian.PutUint16(out[contentStart+16:contentStart+18], cs)
		}
		crc := CRCITU(out[2:crcEnd])
		binary.BigEndian.PutUint16(out[crcEnd:crcEnd+2], crc)
		return encodeMaybeHex(out, isHex), nil

	case ProtoCalAmp:
		pos, mobileIDBytes, mobileIDType, hasType, idOffset, idLen, err := parseCalAmpOptions(out)
		if err != nil {
			return nil, err
		}
		if idLen > 0 && idOffset+idLen <= len(out) {
			switch {
			case idLen == 8:
				bcd, _ := EncodeIMEIBCD(SyntheticSafeIMEI)
				copy(out[idOffset:idOffset+8], bcd)
			case idLen == 15 && ((hasType && mobileIDType == 4) || allDigits(string(mobileIDBytes))):
				copy(out[idOffset:idOffset+15], []byte(SyntheticSafeIMEI))
			case hasType && mobileIDType == 4:
				for k := idOffset; k < idOffset+idLen; k++ {
					out[k] = '0'
				}
			default:
				clear(out[idOffset : idOffset+idLen])
			}
		}
		hdrPos := pos + 4
		switch fr.ReportType {
		case "LMDirect_Type2":
			if hdrPos+16 <= len(out) {
				binary.BigEndian.PutUint32(out[hdrPos+8:hdrPos+12], uint32FromInt32(syntheticLatE7))
				binary.BigEndian.PutUint32(out[hdrPos+12:hdrPos+16], uint32FromInt32(syntheticLonE7))
			}
		case "LMDirect_Type10":
			if hdrPos+12 <= len(out) {
				binary.BigEndian.PutUint32(out[hdrPos+4:hdrPos+8], uint32FromInt32(syntheticLatE7))
				binary.BigEndian.PutUint32(out[hdrPos+8:hdrPos+12], uint32FromInt32(syntheticLonE7))
			}
		}
		return encodeMaybeHex(out, isHex), nil

	default:
		return nil, fmt.Errorf("cannot redact unsupported protocol %s", fr.Protocol)
	}
}
