package frame

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// BuildQueclinkSACK builds the ASCII +SACK:<hex_count>$ acknowledgment packet.
func BuildQueclinkSACK(countHex string) string {
	c := strings.ToUpper(strings.TrimSpace(countHex))
	if c == "" {
		c = "0000"
	}
	return "+SACK:" + c + "$"
}

// DecodeQueclink parses ASCII Queclink @Track frames (+RESP:GT..., +BUFF:GT..., +ACK:GT...).
func DecodeQueclink(raw []byte) (*Frame, error) {
	s := strings.TrimSpace(string(raw))
	if !strings.HasSuffix(s, "$") {
		return nil, fmt.Errorf("queclink frame must end with '$'")
	}
	body := strings.TrimSuffix(s, "$")
	if !strings.HasPrefix(body, "+RESP:GT") && !strings.HasPrefix(body, "+BUFF:GT") && !strings.HasPrefix(body, "+ACK:GT") {
		return nil, fmt.Errorf("unsupported Queclink header")
	}

	fields := strings.Split(body, ",")
	if len(fields) < 5 {
		return nil, fmt.Errorf("queclink packet has too few fields (%d)", len(fields))
	}

	_, reportType, _ := strings.Cut(fields[0], ":")
	imei := strings.TrimSpace(fields[2])
	countHex := fields[len(fields)-1]
	ackASCII := BuildQueclinkSACK(countHex)
	ackHex := strings.ToUpper(hex.EncodeToString([]byte(ackASCII)))

	fr := &Frame{
		Protocol:   ProtoQueclink,
		IMEI:       imei,
		ReportType: reportType,
		CRCOK:      true, // ASCII framing delimited by header + '$'
		AckASCII:   ackASCII,
		AckHex:     ackHex,
	}

	if strings.HasPrefix(fields[0], "+ACK:GT") || reportType == "GTHBD" {
		fr.IsHeartbeat = reportType == "GTHBD"
		return fr, nil
	}

	// Standard Queclink @Track layout for GTFRI, GTIGN, GTIGF, GTTOW, GTSPD, GTHBM, GTSTT, GTERI, etc.:
	// 0:header, 1:proto_ver, 2:imei, 3:device_name, ..., report-specific gnss tuple ...
	// Search for GNSS tuple: HDOP,Speed,Azimuth,Altitude,Longitude,Latitude,YYYYMMDDHHMMSS
	rec, ok := extractQueclinkRecord(reportType, fields)
	if ok {
		fr.Records = []Record{rec}
	}
	return fr, nil
}

func extractQueclinkRecord(reportType string, fields []string) (Record, bool) {
	// Locate the 14-char YYYYMMDDHHMMSS UTC timestamp field following lon,lat.
	tsIdx := -1
	for i := 7; i < len(fields)-1; i++ {
		f := strings.TrimSpace(fields[i])
		if len(f) == 14 && allDigits(f) && (strings.HasPrefix(f, "20") || strings.HasPrefix(f, "19")) {
			// Verify preceding two fields parse as longitude and latitude decimals.
			if _, err1 := ParseDecimalScaled(fields[i-1], 7); err1 == nil {
				if _, err2 := ParseDecimalScaled(fields[i-2], 7); err2 == nil {
					tsIdx = i
					break
				}
			}
		}
	}

	var rec Record
	if tsIdx >= 7 {
		latE7, _ := ParseDecimalScaled(fields[tsIdx-1], 7)
		lonE7, _ := ParseDecimalScaled(fields[tsIdx-2], 7)
		altScaled, errAlt := ParseDecimalScaled(fields[tsIdx-3], 0)
		hdg, _ := strconv.Atoi(strings.TrimSpace(fields[tsIdx-4]))
		spdX10, _ := ParseDecimalScaled(fields[tsIdx-5], 1)
		hdopX10, _ := ParseDecimalScaled(fields[tsIdx-6], 1)

		var t time.Time
		if parsed, err := time.Parse("20060102150405", strings.TrimSpace(fields[tsIdx])); err == nil {
			t = parsed.UTC()
		} else {
			t = time.Now().UTC()
		}

		altM := int32(0)
		if errAlt == nil {
			altM = int32(altScaled)
		}
		if hdg < 0 || hdg > 360 {
			hdg = 0
		}

		rec = Record{
			TimestampMs: t.UnixMilli(),
			RecordedAt:  t.Format(time.RFC3339),
			GNSS: GNSSElement{
				LatE7:       latE7,
				LonE7:       lonE7,
				AltitudeM:   altM,
				HeadingDeg:  uint16(hdg),
				SpeedKmhX10: spdX10,
				HDOPX10:     hdopX10,
				FixValid:    latE7 != 0 || lonE7 != 0,
			},
		}
	} else {
		// Fallback to sent-time field near end if present.
		sentStr := strings.TrimSpace(fields[len(fields)-2])
		t := time.Now().UTC()
		if len(sentStr) == 14 && allDigits(sentStr) {
			if parsed, err := time.Parse("20060102150405", sentStr); err == nil {
				t = parsed.UTC()
			}
		}
		rec = Record{
			TimestampMs: t.UnixMilli(),
			RecordedAt:  t.Format(time.RFC3339),
		}
	}

	// Extract common GTFRI trailing battery/odometer/external voltage when available.
	var ios []IOElement
	if reportType == "GTFRI" && len(fields) >= 20 {
		// Standard GTFRI: external power mV at field[4] or battery % near len-5.
		if bat, err := strconv.ParseUint(strings.TrimSpace(fields[len(fields)-4]), 10, 64); err == nil && bat <= 100 {
			ios = append(ios, IOElement{ID: 113, Size: 1, UintVal: bat, IntVal: int64(bat)})
		}
		if odoKmX10, err := ParseDecimalScaled(fields[len(fields)-7], 1); err == nil && odoKmX10 >= 0 {
			odoM := odoKmX10 * 100
			ios = append(ios, IOElement{ID: 16, Size: 4, UintVal: uint64(odoM), IntVal: odoM})
		}
	}
	if reportType == "GTIGN" {
		rec.Events = append(rec.Events, "ignition_on")
		ios = append(ios, IOElement{ID: 239, Size: 1, UintVal: 1, IntVal: 1})
	} else if reportType == "GTIGF" {
		rec.Events = append(rec.Events, "ignition_off")
		ios = append(ios, IOElement{ID: 239, Size: 1, UintVal: 0, IntVal: 0})
	} else if reportType == "GTTOW" {
		rec.Events = append(rec.Events, "towing")
	} else if reportType == "GTSPD" {
		rec.Events = append(rec.Events, "overspeed")
	} else if reportType == "GTHBM" {
		rec.Events = append(rec.Events, "harsh_behavior")
	}
	rec.IO = ios
	return rec, true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
