package frame

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

// BuildGT06ACK builds the exact 10-byte Concox GT06 acknowledgment frame:
// 0x78 0x78 0x05 <proto> <serial_2B> <crc_itu_2B> 0x0D 0x0A.
func BuildGT06ACK(proto byte, serial uint16) []byte {
	out := make([]byte, 10)
	out[0] = 0x78
	out[1] = 0x78
	out[2] = 0x05
	out[3] = proto
	binary.BigEndian.PutUint16(out[4:6], serial)
	crc := CRCITU(out[2:6])
	binary.BigEndian.PutUint16(out[6:8], crc)
	out[8] = 0x0D
	out[9] = 0x0A
	return out
}

// BuildGT06TimeACK builds the 16-byte Concox GT06 UTC time calibration response for protocol 0x8A:
// 0x78 0x78 0x0B 0x8A <YY MM DD hh mm ss> <serial_2B> <crc_itu_2B> 0x0D 0x0A.
func BuildGT06TimeACK(serial uint16, now time.Time) []byte {
	u := now.UTC()
	out := make([]byte, 16)
	out[0] = 0x78
	out[1] = 0x78
	out[2] = 0x0B
	out[3] = 0x8A
	yr := u.Year() - 2000
	if yr < 0 {
		yr = 0
	} else if yr > 99 {
		yr = yr % 100
	}
	out[4] = byte(yr)
	out[5] = byte(u.Month())
	out[6] = byte(u.Day())
	out[7] = byte(u.Hour())
	out[8] = byte(u.Minute())
	out[9] = byte(u.Second())
	binary.BigEndian.PutUint16(out[10:12], serial)
	crc := CRCITU(out[2:12])
	binary.BigEndian.PutUint16(out[12:14], crc)
	out[14] = 0x0D
	out[15] = 0x0A
	return out
}

func gt06BatteryPctFromLevel(level uint8) uint64 {
	switch level {
	case 0:
		return 0
	case 1:
		return 10
	case 2:
		return 20
	case 3:
		return 40
	case 4:
		return 65
	case 5:
		return 85
	default:
		return 100
	}
}

func gt06AlarmEvent(alarmCode uint8) string {
	switch alarmCode {
	case 0x01:
		return "sos"
	case 0x02:
		return "power_cut"
	case 0x03:
		return "vibration"
	case 0x04:
		return "geofence_in"
	case 0x05:
		return "geofence_out"
	case 0x06:
		return "overspeed"
	case 0x09:
		return "towing"
	case 0x0E:
		return "low_battery"
	case 0x13:
		return "tamper"
	default:
		return ""
	}
}

// DecodeGT06 parses Concox / Jimi GT06 frames (0x78 0x78 short or 0x79 0x79 extended).
func DecodeGT06(raw []byte) (*Frame, error) {
	if len(raw) < 10 {
		return nil, fmt.Errorf("GT06 frame too short (%d bytes)", len(raw))
	}
	var lenFieldBytes int
	var pktLen int
	switch {
	case raw[0] == 0x78 && raw[1] == 0x78:
		lenFieldBytes = 1
		pktLen = int(raw[2])
	case raw[0] == 0x79 && raw[1] == 0x79:
		lenFieldBytes = 2
		pktLen = int(binary.BigEndian.Uint16(raw[2:4]))
	default:
		return nil, fmt.Errorf("invalid GT06 start bytes 0x%02X 0x%02X", raw[0], raw[1])
	}

	// pktLen covers: proto(1) + content(N) + serial(2) + crc(2)
	totalLen := 2 + lenFieldBytes + pktLen + 2
	if pktLen < 5 || len(raw) != totalLen {
		return nil, fmt.Errorf("GT06 packet length %d out of bounds for %d bytes", pktLen, len(raw))
	}
	if raw[totalLen-2] != 0x0D || raw[totalLen-1] != 0x0A {
		return nil, fmt.Errorf("GT06 missing 0D 0A stop bits")
	}

	crcStart := 2
	crcEnd := 2 + lenFieldBytes + pktLen - 2
	expectedCRC := uint32(CRCITU(raw[crcStart:crcEnd]))
	actualCRC := uint32(binary.BigEndian.Uint16(raw[crcEnd : crcEnd+2]))

	proto := raw[2+lenFieldBytes]
	serial := binary.BigEndian.Uint16(raw[crcEnd-2 : crcEnd])
	content := raw[2+lenFieldBytes+1 : crcEnd-2]

	fr := &Frame{
		Protocol:     ProtoGT06,
		GT06Proto:    proto,
		SerialNumber: serial,
		CRCOK:        actualCRC == expectedCRC,
		ExpectedCRC:  expectedCRC,
		ActualCRC:    actualCRC,
	}

	// 10-byte GT06 server ACK packet (pktLen == 5, zero content bytes).
	// Exclude 0x8A (device Time Check request), which also has pktLen == 5 and requires a 16-byte UTC reply.
	if len(content) == 0 && pktLen == 5 && proto != 0x8A {
		fr.ReportType = fmt.Sprintf("ACK_0x%02X", proto)
		return fr, nil
	}

	switch proto {
	case 0x80, 0x15, 0x21:
	case 0x8A:
		ack := BuildGT06TimeACK(serial, time.Unix(0, 0).UTC())
		fr.AckBytes = ack
		fr.AckHex = strings.ToUpper(hex.EncodeToString(ack))
	default:
		ack := BuildGT06ACK(proto, serial)
		fr.AckBytes = ack
		fr.AckHex = strings.ToUpper(hex.EncodeToString(ack))
	}

	switch proto {
	case 0x8A: // Device Time Check / Calibration Request -> 16-byte UTC reply
		fr.ReportType = "GT06_TIME_0x8A"
		fr.IsHandshakeOnly = true
		return fr, nil

	case 0x01: // Login with 8-byte BCD IMEI
		if len(content) < 8 {
			return nil, fmt.Errorf("GT06 login payload too short (%d bytes)", len(content))
		}
		imei, err := DecodeIMEIBCD(content[:8])
		if err != nil {
			return nil, fmt.Errorf("GT06 login IMEI decode: %w", err)
		}
		fr.IMEI = imei
		fr.IsHandshakeOnly = true
		return fr, nil

	case 0x13, 0x23: // 2G Heartbeat (0x13) / 4G LTE Heartbeat (0x23)
		if len(content) < 3 {
			return nil, fmt.Errorf("GT06 heartbeat payload too short (%d bytes)", len(content))
		}
		fr.IsHeartbeat = true
		return fr, nil

	case 0x80, 0x15: // Server Command (0x80) or Terminal Command Response (0x15)
		if len(content) < 5 {
			return nil, fmt.Errorf("GT06 command 0x%02X payload too short (%d bytes)", proto, len(content))
		}
		cmdLen := int(content[0])
		var textBytes []byte
		if cmdLen >= 4 && 1+cmdLen <= len(content) {
			textBytes = content[5 : 1+cmdLen]
		} else {
			textBytes = content[5:]
		}
		text := strings.TrimRight(string(textBytes), "\x00")
		dir := "response"
		fr.ReportType = "GT06_RESP_0x15"
		if proto == 0x80 {
			dir = "request"
			fr.ReportType = "GT06_CMD_0x80"
		}
		fr.Command = &CommandFrame{
			Direction: dir,
			TypeByte:  proto,
			Quantity:  1,
			Text:      text,
		}
		return fr, nil

	case 0x21: // Extended Terminal Command Response (ASCII or UTF-16BE)
		if len(content) < 5 {
			return nil, fmt.Errorf("GT06 command 0x21 payload too short (%d bytes)", len(content))
		}
		enc := content[4]
		rawText := content[5:]
		var text string
		if enc == 0x02 && len(rawText) >= 2 {
			nU16 := len(rawText) / 2
			u16 := make([]uint16, nU16)
			for i := 0; i < nU16; i++ {
				u16[i] = binary.BigEndian.Uint16(rawText[2*i : 2*i+2])
			}
			text = string(utf16.Decode(u16))
		} else {
			text = string(rawText)
		}
		text = strings.TrimRight(text, "\x00")
		fr.ReportType = "GT06_RESP_0x21"
		fr.Command = &CommandFrame{
			Direction: "response",
			TypeByte:  0x21,
			Quantity:  1,
			Text:      text,
		}
		return fr, nil

	case 0x10, 0x12, 0x22, 0x16, 0x26, 0xA0, 0x27: // GPS Location / 4G Location / Alarm / 4G Alarm
		if len(content) < 18 {
			return nil, fmt.Errorf("GT06 location/alarm content too short (%d bytes)", len(content))
		}
		yr := 2000 + int(content[0])
		mon := time.Month(content[1])
		day := int(content[2])
		hr := int(content[3])
		min := int(content[4])
		sec := int(content[5])
		if mon < 1 || mon > 12 || day < 1 || day > 31 || hr > 23 || min > 59 || sec > 59 {
			return nil, fmt.Errorf("invalid GT06 timestamp %04d-%02d-%02d %02d:%02d:%02d", yr, mon, day, hr, min, sec)
		}
		ts := time.Date(yr, mon, day, hr, min, sec, 0, time.UTC)
		if ts.Month() != mon || ts.Day() != day {
			return nil, fmt.Errorf("invalid GT06 calendar date %04d-%02d-%02d", yr, mon, day)
		}

		sats := content[6] & 0x0F
		latRaw := int64(binary.BigEndian.Uint32(content[7:11]))
		lonRaw := int64(binary.BigEndian.Uint32(content[11:15]))
		// Exact integer conversion from 1/30,000 minute = 1/1,800,000 degree to 1e-7 degrees.
		latE7 := (latRaw * 10_000_000) / 1_800_000
		lonE7 := (lonRaw * 10_000_000) / 1_800_000

		speedKmh := int64(content[15])
		courseStatus := binary.BigEndian.Uint16(content[16:18])
		heading := courseStatus & 0x03FF
		gpsPositioned := (courseStatus & (1 << 12)) != 0
		westLon := (courseStatus & (1 << 11)) != 0
		northLat := (courseStatus & (1 << 10)) != 0

		if !northLat {
			latE7 = -latE7
		}
		if westLon {
			lonE7 = -lonE7
		}

		rec := Record{
			TimestampMs: ts.UnixMilli(),
			RecordedAt:  ts.Format(time.RFC3339),
			GNSS: GNSSElement{
				LatE7:       latE7,
				LonE7:       lonE7,
				HeadingDeg:  heading,
				SpeedKmhX10: speedKmh * 10,
				Satellites:  sats,
				FixValid:    gpsPositioned && (latE7 != 0 || lonE7 != 0),
			},
		}

		// Extended 0x22 location appends 8B LBS (9B when MCC&0x8000 indicates 2B MNC), 1B ACC, 1B upload mode, 1B realtime, 4B mileage.
		if proto == 0x22 && len(content) >= 20 {
			lbsBytes := 8
			if binary.BigEndian.Uint16(content[18:20])&0x8000 != 0 {
				lbsBytes = 9
			}
			off := 18 + lbsBytes
			if len(content) > off {
				acc := uint64(content[off] & 0x01)
				rec.IO = append(rec.IO, IOElement{ID: 239, Size: 1, UintVal: acc, IntVal: int64(acc)})
				if acc == 1 {
					rec.Events = append(rec.Events, "ignition_on")
				} else {
					rec.Events = append(rec.Events, "ignition_off")
				}
				if len(content) >= off+7 {
					mileageM := binary.BigEndian.Uint32(content[off+3 : off+7])
					rec.IO = append(rec.IO, IOElement{ID: 16, Size: 4, UintVal: uint64(mileageM), IntVal: int64(mileageM)})
				}
			}
		}

		// 4G LTE 0xA0 location appends 4G LBS ([MCC 2B][MNC 1B/2B][LAC 4B][CellID 8B]) then ACC, UploadMode, Realtime, 4B Mileage.
		if proto == 0xA0 && len(content) >= 20 {
			mcc := binary.BigEndian.Uint16(content[18:20])
			lbsBytes := 15 // 2B MCC + 1B MNC + 4B LAC + 8B CellID
			if mcc&0x8000 != 0 {
				lbsBytes = 16 // 2B MNC
			}
			off := 18 + lbsBytes
			if len(content) > off {
				acc := uint64(content[off] & 0x01)
				rec.IO = append(rec.IO, IOElement{ID: 239, Size: 1, UintVal: acc, IntVal: int64(acc)})
				if acc == 1 {
					rec.Events = append(rec.Events, "ignition_on")
				} else {
					rec.Events = append(rec.Events, "ignition_off")
				}
				if len(content) >= off+7 {
					mileageM := binary.BigEndian.Uint32(content[off+3 : off+7])
					rec.IO = append(rec.IO, IOElement{ID: 16, Size: 4, UintVal: uint64(mileageM), IntVal: int64(mileageM)})
				}
			}
		}

		// 0x16 / 0x26 / 0x27 alarm frames carry LBS block + 5B terminal status block (+ optional 4B mileage on 0x27).
		if (proto == 0x16 || proto == 0x26 || proto == 0x27) && len(content) >= 23 {
			statusStart := -1
			rem := len(content) - 18
			lbsLen := int(content[18])
			if proto == 0x16 || proto == 0x26 {
				switch {
				case lbsLen >= 8 && (rem == 1+lbsLen+5 || rem == 1+lbsLen+9):
					statusStart = 18 + 1 + lbsLen
				case lbsLen >= 9 && (rem == lbsLen+5 || rem == lbsLen+9):
					statusStart = 18 + lbsLen
				default:
					statusStart = len(content) - 5
				}
			} else { // 0x27 4G LTE Alarm
				if lbsLen >= 8 && (rem == 1+lbsLen+5 || rem == 1+lbsLen+9) {
					statusStart = 18 + 1 + lbsLen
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
					}
				}
				if statusStart < 0 {
					statusStart = len(content) - 5
				}
			}
			if statusStart >= 0 && statusStart+5 <= len(content) {
				termInfo := content[statusStart]
				voltLevel := content[statusStart+1]
				gsmSig := content[statusStart+2]
				alarmByte := content[statusStart+3]

				acc := uint64((termInfo >> 1) & 0x01)
				batPct := gt06BatteryPctFromLevel(voltLevel)
				rec.IO = append(rec.IO,
					IOElement{ID: 239, Size: 1, UintVal: acc, IntVal: int64(acc)},
					IOElement{ID: 113, Size: 1, UintVal: batPct, IntVal: int64(batPct)},
					IOElement{ID: 21, Size: 1, UintVal: uint64(gsmSig), IntVal: int64(gsmSig)},
				)
				if statusStart+9 <= len(content) {
					mileageM := binary.BigEndian.Uint32(content[statusStart+5 : statusStart+9])
					rec.IO = append(rec.IO, IOElement{ID: 16, Size: 4, UintVal: uint64(mileageM), IntVal: int64(mileageM)})
				}

				if alarmByte != 0 {
					rec.AlarmCode = alarmByte
					if ev := gt06AlarmEvent(alarmByte); ev != "" {
						rec.Events = append(rec.Events, ev)
					}
				} else {
					termAlarm := (termInfo >> 3) & 0x07
					rec.AlarmCode = termAlarm
					switch termAlarm {
					case 0x04:
						rec.Events = append(rec.Events, "sos")
					case 0x03:
						rec.Events = append(rec.Events, "low_battery")
					case 0x02:
						rec.Events = append(rec.Events, "power_cut")
					case 0x01:
						rec.Events = append(rec.Events, "vibration")
					}
				}
			}
		}

		fr.Records = []Record{rec}
		return fr, nil

	default:
		return fr, nil
	}
}
