package frame

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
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
	if pktLen < 5 || len(raw) < totalLen {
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

	ack := BuildGT06ACK(proto, serial)
	fr := &Frame{
		Protocol:     ProtoGT06,
		GT06Proto:    proto,
		SerialNumber: serial,
		CRCOK:        actualCRC == expectedCRC,
		ExpectedCRC:  expectedCRC,
		ActualCRC:    actualCRC,
		AckBytes:     ack,
		AckHex:       strings.ToUpper(hex.EncodeToString(ack)),
	}

	// 10-byte GT06 server ACK packet (pktLen == 5, zero content bytes).
	if len(content) == 0 && pktLen == 5 {
		fr.ReportType = fmt.Sprintf("ACK_0x%02X", proto)
		return fr, nil
	}

	switch proto {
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

	case 0x13: // Heartbeat / Status
		if len(content) < 3 {
			return nil, fmt.Errorf("GT06 heartbeat payload too short (%d bytes)", len(content))
		}
		fr.IsHeartbeat = true
		return fr, nil

	case 0x12, 0x22, 0x16, 0x26: // GPS Location / Alarm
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

		// Extended 0x22 location appends 8B LBS, 1B ACC (offset 26), 1B upload mode, 1B realtime, 4B mileage (offset 29..33).
		if proto == 0x22 && len(content) >= 27 {
			acc := uint64(content[26] & 0x01)
			rec.IO = append(rec.IO, IOElement{ID: 239, Size: 1, UintVal: acc, IntVal: int64(acc)})
			if acc == 1 {
				rec.Events = append(rec.Events, "ignition_on")
			} else {
				rec.Events = append(rec.Events, "ignition_off")
			}
			if len(content) >= 33 {
				mileageM := binary.BigEndian.Uint32(content[29:33])
				rec.IO = append(rec.IO, IOElement{ID: 16, Size: 4, UintVal: uint64(mileageM), IntVal: int64(mileageM)})
			}
		}

		// 0x16 / 0x26 alarm frames carry LBS block (1B lbsLen + lbsData) + 5B terminal status block.
		if (proto == 0x16 || proto == 0x26) && len(content) >= 23 {
			statusStart := -1
			lbsLen := int(content[18])
			switch {
			case lbsLen >= 9 && 18+lbsLen+5 <= len(content):
				statusStart = 18 + lbsLen
			case lbsLen >= 8 && 18+1+lbsLen+5 <= len(content):
				statusStart = 18 + 1 + lbsLen
			default:
				statusStart = len(content) - 5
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
