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

	fr := &Frame{
		Protocol:     ProtoGT06,
		GT06Proto:    proto,
		SerialNumber: serial,
		CRCOK:        actualCRC == expectedCRC,
		ExpectedCRC:  expectedCRC,
		ActualCRC:    actualCRC,
		AckHex:       strings.ToUpper(hex.EncodeToString(BuildGT06ACK(proto, serial))),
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
		ts := time.Date(yr, mon, day, hr, min, sec, 0, time.UTC)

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

		if (proto == 0x16 || proto == 0x26) && len(content) >= 27 {
			termInfo := content[len(content)-5]
			voltLevel := content[len(content)-4]
			gsmSig := content[len(content)-3]
			alarmCode := (termInfo >> 3) & 0x07
			rec.AlarmCode = alarmCode
			rec.IO = []IOElement{
				{ID: 67, Size: 2, UintVal: uint64(voltLevel) * 650, IntVal: int64(voltLevel) * 650},
				{ID: 21, Size: 1, UintVal: uint64(gsmSig), IntVal: int64(gsmSig)},
			}
			switch alarmCode {
			case 0x04:
				rec.Events = append(rec.Events, "sos")
			case 0x02:
				rec.Events = append(rec.Events, "power_cut")
			case 0x01:
				rec.Events = append(rec.Events, "vibration")
			}
		}
		fr.Records = []Record{rec}
		return fr, nil

	default:
		return fr, nil
	}
}
