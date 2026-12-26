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
			case 11, 14, 76, 77, 78, 79, 80, 195, 196, 197, 198, 205, 206, 207, 218, 219, 220, 221, 238, 241, 636: // ICCID/IMSI, 1-Wire ROM IDs, Tachograph Driver 1/2, iButton, Cell ID/LAC/PLMN, RFID, User ID
				el.UintVal = 0
				el.IntVal = 0
				if el.BytesHex != "" {
					el.BytesHex = strings.Repeat("0", len(el.BytesHex))
				}
			case 256, 331, 332, 333, 334, 385, 387, 403, 548, 871, 11317: // VIN, BLE MACs/lists, ISO6709, Driver Name
				el.UintVal = 0
				el.IntVal = 0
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
		fields := strings.Split(strings.TrimSuffix(strings.TrimSpace(s), "$"), ",")
		if len(fields) > 2 && strings.TrimSpace(fields[2]) != "" {
			fields[2] = SyntheticSafeIMEI
		}
		if len(fields) > 3 && strings.TrimSpace(fields[3]) != "" {
			fields[3] = "REDACTED"
		}
		// Scrub sensitive non-GNSS report payloads and +ACK command echoes completely.
		scrubAllPayload := strings.HasPrefix(fields[0], "+ACK:GT") && fr.ReportType != "GTHBD"
		switch fr.ReportType {
		case "GTCID", "GTINF", "GTLBS", "GTGSM", "GTWIF", "GTIDA", "GTCAN", "GTBDA", "GTBLE":
			scrubAllPayload = true
		}
		if scrubAllPayload {
			for i := 3; i < len(fields)-2; i++ {
				if strings.TrimSpace(fields[i]) != "" {
					fields[i] = "0"
				}
			}
			red := []byte(strings.Join(fields, ",") + "$")
			return encodeMaybeHex(red, isHex), nil
		}
		tailGuard := 2
		if (fr.ReportType == "GTFRI" || fr.ReportType == "GTERI") && len(fields) >= 20 {
			tailGuard = 4
		}
		for i := 10; i < len(fields)-2; i++ {
			if _, _, _, ok := isQueclinkGNSSTupleAt(fields, i); ok {
				fields[i-2] = "-122.000000"
				fields[i-1] = "37.000000"
				for k := 1; k <= 4 && i+k < len(fields)-tailGuard; k++ {
					if strings.TrimSpace(fields[i+k]) != "" {
						fields[i+k] = "0000"
					}
				}
				i += 4
				continue
			}
			// Indoor / no-fix tuple: empty Lon,Lat,Timestamp followed by MCC,MNC,LAC,CellID
			if strings.TrimSpace(fields[i-2]) == "" &&
				strings.TrimSpace(fields[i-1]) == "" &&
				strings.TrimSpace(fields[i]) == "" &&
				i+4 < len(fields)-tailGuard {
				for k := 1; k <= 4; k++ {
					if strings.TrimSpace(fields[i+k]) != "" {
						fields[i+k] = "0000"
					}
				}
				i += 4
			}
		}
		red := []byte(strings.Join(fields, ",") + "$")
		return encodeMaybeHex(red, isHex), nil

	case ProtoTeltonikaCodec8, ProtoTeltonikaCodec8E, ProtoTeltonikaCodec16, ProtoTeltonikaCodec12, ProtoTeltonikaCodec13, ProtoTeltonikaCodec14:
		if fr.IsHandshakeOnly && len(out) >= 17 && out[0] == 0x00 && out[1] == 0x0F {
			copy(out[2:17], []byte(SyntheticSafeIMEI))
			return encodeMaybeHex(out, isHex), nil
		}
		if fr.CodecID == 0x0C || fr.CodecID == 0x0D || fr.CodecID == 0x0E {
			qty := uint8(1)
			typeByte := byte(0x05)
			if fr.Command != nil {
				if fr.Command.Quantity > 0 {
					qty = fr.Command.Quantity
				}
				if fr.Command.TypeByte != 0 {
					typeByte = fr.Command.TypeByte
				}
			}
			redText := []byte("REDACTED")
			var cmdPayload []byte
			switch fr.CodecID {
			case 0x0D:
				// Codec 13 prepends a 4-byte Unix timestamp before command text.
				cmdPayload = make([]byte, 4+len(redText))
				copy(cmdPayload[4:], redText)
			case 0x0E:
				// Codec 14 prepends an 8-byte embedded IMEI before command text.
				cmdPayload = make([]byte, 8+len(redText))
				bcd, _ := EncodeIMEIBCD(SyntheticSafeIMEI)
				copy(cmdPayload[:8], bcd)
				copy(cmdPayload[8:], redText)
			default:
				cmdPayload = redText
			}
			avl := make([]byte, 0, 2+int(qty)*(5+len(cmdPayload))+1)
			avl = append(avl, fr.CodecID, qty)
			for i := 0; i < int(qty); i++ {
				avl = append(avl, typeByte)
				avl = appendUint32(avl, uint32(len(cmdPayload)))
				avl = append(avl, cmdPayload...)
			}
			avl = append(avl, qty)
			if isTeltonikaUDPLike(out) {
				pktLen := 2 + 1 + 1 + 2 + 15 + len(avl)
				udpOut := make([]byte, 2+pktLen)
				binary.BigEndian.PutUint16(udpOut[0:2], uint16(pktLen))
				binary.BigEndian.PutUint16(udpOut[2:4], fr.UDPPacketID)
				udpOut[4] = 0x01
				udpOut[5] = fr.UDPAVLPktID
				binary.BigEndian.PutUint16(udpOut[6:8], 15)
				copy(udpOut[8:23], []byte(SyntheticSafeIMEI))
				copy(udpOut[23:], avl)
				return encodeMaybeHex(udpOut, isHex), nil
			}
			return encodeMaybeHex(wrapTeltonikaTCP(avl), isHex), nil
		}
		if len(fr.Records) == 0 {
			if isTeltonikaUDPLike(out) {
				copy(out[8:23], []byte(SyntheticSafeIMEI))
				return encodeMaybeHex(out, isHex), nil
			}
			dataLen := int(binary.BigEndian.Uint32(out[4:8]))
			if 8+dataLen+4 <= len(out) {
				crc := CRC16IBM(out[8 : 8+dataLen])
				binary.BigEndian.PutUint32(out[8+dataLen:8+dataLen+4], uint32(crc))
			}
			return encodeMaybeHex(out, isHex), nil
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
		contentEnd := crcEnd - 2
		switch fr.GT06Proto {
		case 0x13, 0x23, 0x8A: // Heartbeat / UTC time calibration (no PII)
		case 0x01:
			if contentStart+8 <= contentEnd {
				bcd, _ := EncodeIMEIBCD(SyntheticSafeIMEI)
				copy(out[contentStart:contentStart+8], bcd)
				if contentStart+8 < contentEnd {
					clear(out[contentStart+8 : contentEnd])
				}
			}
		case 0x10, 0x12, 0x22, 0x16, 0x26, 0xA0, 0x27, 0x1A, 0x2A:
			if contentStart+18 <= contentEnd {
				binary.BigEndian.PutUint32(out[contentStart+7:contentStart+11], 66600000)
				binary.BigEndian.PutUint32(out[contentStart+11:contentStart+15], 219600000)
				// Set North (bit 10) + West (bit 11) + GPS positioned (bit 12).
				cs := binary.BigEndian.Uint16(out[contentStart+16 : contentStart+18])
				cs |= (1 << 10) | (1 << 11) | (1 << 12)
				binary.BigEndian.PutUint16(out[contentStart+16:contentStart+18], cs)

				content := out[contentStart:contentEnd]
				switch fr.GT06Proto {
				case 0x10, 0x1A, 0x2A:
					if len(content) > 18 {
						clear(content[18:])
					}
				case 0x12, 0x22:
					if len(content) > 18 {
						lbsBytes := 8
						var mncFlag byte
						if fr.GT06Proto == 0x22 && len(content) >= 20 {
							if binary.BigEndian.Uint16(content[18:20])&0x8000 != 0 {
								lbsBytes = 9
								mncFlag = content[18] & 0x80
							}
						}
						lbsEnd := 18 + lbsBytes
						if lbsEnd > len(content) {
							lbsEnd = len(content)
						}
						clear(content[18:lbsEnd])
						if mncFlag != 0 {
							content[18] = mncFlag
						}
					}
				case 0xA0:
					if len(content) >= 20 {
						mcc := binary.BigEndian.Uint16(content[18:20])
						lbsBytes := 15
						if mcc&0x8000 != 0 {
							lbsBytes = 16
						}
						mncFlag := content[18] & 0x80
						lbsEnd := 18 + lbsBytes
						if lbsEnd > len(content) {
							lbsEnd = len(content)
						}
						clear(content[18:lbsEnd])
						content[18] = mncFlag
					}
				case 0x16, 0x26, 0x27:
					if len(content) >= 23 {
						statusStart := -1
						rem := len(content) - 18
						lbsLen := int(content[18])
						lbsStart := 18
						keepMNCFlag := false
						if fr.GT06Proto == 0x16 || fr.GT06Proto == 0x26 {
							switch {
							case lbsLen >= 8 && (rem == 1+lbsLen+5 || rem == 1+lbsLen+9):
								statusStart = 18 + 1 + lbsLen
								lbsStart = 19
							case lbsLen >= 9 && (rem == lbsLen+5 || rem == lbsLen+9):
								statusStart = 18 + lbsLen
							default:
								statusStart = len(content) - 5
							}
						} else {
							if lbsLen >= 8 && (rem == 1+lbsLen+5 || rem == 1+lbsLen+9) {
								statusStart = 18 + 1 + lbsLen
								lbsStart = 19
							} else if lbsLen >= 9 && (rem == lbsLen+5 || rem == lbsLen+9) {
								statusStart = 18 + lbsLen
							} else if len(content) >= 20 {
								mcc := binary.BigEndian.Uint16(content[18:20])
								lbs4G := 15
								if mcc&0x8000 != 0 {
									lbs4G = 16
								}
								if rem == lbs4G+5 || rem == lbs4G+9 {
									statusStart = 18 + lbs4G
									keepMNCFlag = true
								}
							}
							if statusStart < 0 {
								statusStart = len(content) - 5
							}
						}
						if statusStart > len(content) {
							statusStart = len(content)
						}
						if lbsStart < statusStart {
							var mncFlag byte
							if keepMNCFlag {
								mncFlag = content[18] & 0x80
							}
							clear(content[lbsStart:statusStart])
							if keepMNCFlag {
								content[18] = mncFlag
							}
						}
					}
				}
			}
		case 0x80, 0x15, 0x21:
			redCmd := []byte("REDACTED")
			var newContent []byte
			if fr.GT06Proto == 0x21 {
				newContent = make([]byte, 5+len(redCmd))
				newContent[4] = 0x01 // ASCII encoding
				copy(newContent[5:], redCmd)
			} else {
				origContent := out[contentStart:contentEnd]
				hasLang := len(origContent) > 1+int(origContent[0])
				extraLen := 0
				if hasLang {
					extraLen = 2
				}
				newContent = make([]byte, 5+len(redCmd)+extraLen)
				newContent[0] = byte(4 + len(redCmd))
				copy(newContent[5:], redCmd)
			}
			newPktLen := 1 + len(newContent) + 4
			if lenFieldBytes == 1 && newPktLen <= 255 {
				rebuilt := make([]byte, 2+1+newPktLen+2)
				rebuilt[0], rebuilt[1], rebuilt[2], rebuilt[3] = 0x78, 0x78, byte(newPktLen), fr.GT06Proto
				copy(rebuilt[4:], newContent)
				binary.BigEndian.PutUint16(rebuilt[4+len(newContent):6+len(newContent)], fr.SerialNumber)
				ce := 6 + len(newContent)
				binary.BigEndian.PutUint16(rebuilt[ce:ce+2], CRCITU(rebuilt[2:ce]))
				rebuilt[ce+2], rebuilt[ce+3] = 0x0D, 0x0A
				return encodeMaybeHex(rebuilt, isHex), nil
			}
			rebuilt := make([]byte, 2+2+newPktLen+2)
			rebuilt[0], rebuilt[1] = 0x79, 0x79
			binary.BigEndian.PutUint16(rebuilt[2:4], uint16(newPktLen))
			rebuilt[4] = fr.GT06Proto
			copy(rebuilt[5:], newContent)
			binary.BigEndian.PutUint16(rebuilt[5+len(newContent):7+len(newContent)], fr.SerialNumber)
			ce := 7 + len(newContent)
			binary.BigEndian.PutUint16(rebuilt[ce:ce+2], CRCITU(rebuilt[2:ce]))
			rebuilt[ce+2], rebuilt[ce+3] = 0x0D, 0x0A
			return encodeMaybeHex(rebuilt, isHex), nil
		case 0x94: // Info transfer (IMSI/ICCID/IMEI/battery)
			if contentStart+1 < contentEnd {
				clear(out[contentStart+1 : contentEnd])
			}
		case 0x17, 0x2C, 0x69, 0x18, 0x28: // WiFi BSSIDs / Multi-cell LBS
			if contentStart+6 < contentEnd {
				clear(out[contentStart+6 : contentEnd])
			}
		default:
			return nil, fmt.Errorf("cannot redact unsupported GT06 protocol 0x%02X", fr.GT06Proto)
		}
		crc := CRCITU(out[2:crcEnd])
		binary.BigEndian.PutUint16(out[crcEnd:crcEnd+2], crc)
		return encodeMaybeHex(out, isHex), nil

	case ProtoCalAmp:
		body, modeA := unwrapCalAmpModeA(out)
		if modeA {
			body = append([]byte(nil), body...)
		} else {
			body = out
		}
		o, _, err := parseCalAmpOptions(body)
		if err != nil {
			return nil, err
		}
		if o.idLen > 0 && o.idOffset+o.idLen <= len(body) {
			switch {
			case o.hasType && o.mobileIDType == 4:
				if o.idLen == 15 {
					copy(body[o.idOffset:o.idOffset+15], []byte(SyntheticSafeIMEI))
				} else {
					for k := o.idOffset; k < o.idOffset+o.idLen; k++ {
						body[k] = '0'
					}
				}
			case o.idLen == 8:
				var bcd []byte
				if body[o.idOffset+7]&0x0F == 0x0F {
					bcd, _ = EncodeIMEIBCDTrailingF(SyntheticSafeIMEI)
				} else {
					bcd, _ = EncodeIMEIBCD(SyntheticSafeIMEI)
				}
				copy(body[o.idOffset:o.idOffset+8], bcd)
			case o.idLen == 15 && allDigits(string(o.mobileIDBytes)):
				copy(body[o.idOffset:o.idOffset+15], []byte(SyntheticSafeIMEI))
			default:
				clear(body[o.idOffset : o.idOffset+o.idLen])
			}
		}
		if o.authLen > 0 && o.authOffset+o.authLen <= len(body) {
			for k := o.authOffset; k < o.authOffset+o.authLen; k++ {
				body[k] = '0'
			}
		}
		for _, sp := range o.extSensitive {
			if sp.length > 0 && sp.offset+sp.length <= len(body) {
				clear(body[sp.offset : sp.offset+sp.length])
			}
		}
		hdrPos := o.pos + 4
		switch fr.ReportType {
		case "LMDirect_Type0", "LMDirect_Type1":
			// Keepalive / ACK body contains no PII.
		case "LMDirect_Type3":
			// ID Report (ESN/IMEI/ICCID/firmware strings).
			if hdrPos < len(body) {
				clear(body[hdrPos:])
			}
		case "LMDirect_Type2", "LMDirect_Type8":
			if hdrPos+16 <= len(body) {
				binary.BigEndian.PutUint32(body[hdrPos+8:hdrPos+12], uint32FromInt32(syntheticLatE7))
				binary.BigEndian.PutUint32(body[hdrPos+12:hdrPos+16], uint32FromInt32(syntheticLonE7))
			}
		case "LMDirect_Type10":
			if hdrPos+12 <= len(body) {
				binary.BigEndian.PutUint32(body[hdrPos+4:hdrPos+8], uint32FromInt32(syntheticLatE7))
				binary.BigEndian.PutUint32(body[hdrPos+8:hdrPos+12], uint32FromInt32(syntheticLonE7))
			}
		default:
			return nil, fmt.Errorf("cannot redact unsupported CalAmp report type %s", fr.ReportType)
		}
		if modeA {
			framed := make([]byte, 2+len(body))
			binary.BigEndian.PutUint16(framed[0:2], uint16(len(body)))
			copy(framed[2:], body)
			return encodeMaybeHex(framed, isHex), nil
		}
		return encodeMaybeHex(body, isHex), nil

	default:
		return nil, fmt.Errorf("cannot redact unsupported protocol %s", fr.Protocol)
	}
}
