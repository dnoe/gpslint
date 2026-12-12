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

// BuildQueclinkHeartbeatSACK builds the +SACK:GTHBD,<proto_ver>,<count>$ acknowledgment packet.
func BuildQueclinkHeartbeatSACK(protoVer, countHex string) string {
	v := strings.TrimSpace(protoVer)
	c := strings.ToUpper(strings.TrimSpace(countHex))
	if c == "" {
		c = "0000"
	}
	return "+SACK:GTHBD," + v + "," + c + "$"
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
	protoVer := strings.TrimSpace(fields[1])
	imei := strings.TrimSpace(fields[2])
	countHex := fields[len(fields)-1]

	var ackASCII string
	switch {
	case reportType == "GTHBD":
		ackASCII = BuildQueclinkHeartbeatSACK(protoVer, countHex)
	case strings.HasPrefix(fields[0], "+ACK:GT"):
		ackASCII = ""
	default:
		ackASCII = BuildQueclinkSACK(countHex)
	}
	var ackBytes []byte
	ackHex := ""
	if ackASCII != "" {
		ackBytes = []byte(ackASCII)
		ackHex = strings.ToUpper(hex.EncodeToString(ackBytes))
	}

	fr := &Frame{
		Protocol:   ProtoQueclink,
		IMEI:       imei,
		ReportType: reportType,
		CRCOK:      true, // ASCII framing delimited by header + '$'
		AckASCII:   ackASCII,
		AckHex:     ackHex,
		AckBytes:   ackBytes,
	}

	if reportType == "GTHBD" {
		fr.IsHeartbeat = true
		return fr, nil
	}
	if strings.HasPrefix(fields[0], "+ACK:GT") {
		fr.Command = &CommandFrame{
			Direction: "response",
			Quantity:  1,
			Text:      s,
		}
		return fr, nil
	}

	fr.Records = extractQueclinkRecords(reportType, fields)
	return fr, nil
}

func isQueclinkGNSSTupleAt(fields []string, tsIdx int) (latE7, lonE7 int64, t time.Time, ok bool) {
	if tsIdx < 7 || tsIdx >= len(fields)-2 {
		return 0, 0, time.Time{}, false
	}
	f := strings.TrimSpace(fields[tsIdx])
	if len(f) != 14 || !allDigits(f) || (!strings.HasPrefix(f, "20") && !strings.HasPrefix(f, "19")) {
		return 0, 0, time.Time{}, false
	}
	parsed, err := time.Parse("20060102150405", f)
	if err != nil {
		return 0, 0, time.Time{}, false
	}
	latStr := strings.TrimSpace(fields[tsIdx-1])
	lonStr := strings.TrimSpace(fields[tsIdx-2])
	if latStr == "" || lonStr == "" {
		return 0, 0, time.Time{}, false
	}
	lat, err1 := ParseDecimalScaled(latStr, 7)
	lon, err2 := ParseDecimalScaled(lonStr, 7)
	if err1 != nil || err2 != nil {
		return 0, 0, time.Time{}, false
	}
	if lat < -900_000_000 || lat > 900_000_000 || lon < -1_800_000_000 || lon > 1_800_000_000 {
		return 0, 0, time.Time{}, false
	}
	return lat, lon, parsed.UTC(), true
}

func extractQueclinkRecords(reportType string, fields []string) []Record {
	var records []Record

	// Locate all GNSS tuples before Send Time (fields[len(fields)-2]):
	// HDOP,Speed,Azimuth,Altitude,Longitude,Latitude,YYYYMMDDHHMMSS
	for i := 7; i < len(fields)-2; i++ {
		latE7, lonE7, ts, ok := isQueclinkGNSSTupleAt(fields, i)
		if !ok {
			continue
		}
		altScaled, errAlt := ParseDecimalScaled(fields[i-3], 0)
		hdg, _ := strconv.Atoi(strings.TrimSpace(fields[i-4]))
		spdX10, _ := ParseDecimalScaled(fields[i-5], 1)
		hdopX10, _ := ParseDecimalScaled(fields[i-6], 1)

		altM := int32(0)
		if errAlt == nil {
			altM = int32(altScaled)
		}
		if hdg < 0 || hdg > 360 {
			hdg = 0
		}

		records = append(records, Record{
			TimestampMs: ts.UnixMilli(),
			RecordedAt:  ts.Format(time.RFC3339),
			GNSS: GNSSElement{
				LatE7:       latE7,
				LonE7:       lonE7,
				AltitudeM:   altM,
				HeadingDeg:  uint16(hdg),
				SpeedKmhX10: spdX10,
				HDOPX10:     hdopX10,
				FixValid:    latE7 != 0 || lonE7 != 0,
			},
		})
		// Skip ahead past the trailing cell IDs to avoid overlapping matches.
		i += 4
	}

	if len(records) == 0 {
		// Indoor / no-fix report: use Send Time at fields[len-2] and mark FixValid=false.
		sentStr := strings.TrimSpace(fields[len(fields)-2])
		t := time.Now().UTC()
		if len(sentStr) == 14 && allDigits(sentStr) {
			if parsed, err := time.Parse("20060102150405", sentStr); err == nil {
				t = parsed.UTC()
			}
		}
		records = append(records, Record{
			TimestampMs: t.UnixMilli(),
			RecordedAt:  t.Format(time.RFC3339),
			GNSS:        GNSSElement{FixValid: false},
		})
	}

	// Extract common trailing battery/odometer/GTERI mask/event metadata onto records.
	var ios []IOElement
	if (reportType == "GTFRI" || reportType == "GTERI") && len(fields) >= 20 {
		if bat, err := strconv.ParseUint(strings.TrimSpace(fields[len(fields)-4]), 10, 64); err == nil && bat <= 100 {
			ios = append(ios, IOElement{ID: 113, Size: 1, UintVal: bat, IntVal: int64(bat)})
		}
		for _, idx := range []int{len(fields) - 7, len(fields) - 6} {
			if idx < 0 || idx >= len(fields) {
				continue
			}
			cand := strings.TrimSpace(fields[idx])
			if cand == "" || (idx == len(fields)-7 && !strings.Contains(cand, ".")) {
				continue
			}
			if odoKmX10, err := ParseDecimalScaled(cand, 1); err == nil && odoKmX10 >= 0 {
				odoM := odoKmX10 * 100
				ios = append(ios, IOElement{ID: 16, Size: 4, UintVal: uint64(odoM), IntVal: odoM})
				break
			}
		}
	}
	if reportType == "GTERI" && len(fields) > 5 {
		if maskHex := strings.TrimSpace(fields[4]); maskHex != "" {
			if maskVal, err := strconv.ParseUint(maskHex, 16, 64); err == nil {
				ios = append(ios, IOElement{ID: 331, Size: 4, UintVal: maskVal, IntVal: int64(maskVal)})
			}
		}
	}

	var events []string
	switch reportType {
	case "GTIGN":
		events = append(events, "ignition_on")
		ios = append(ios, IOElement{ID: 239, Size: 1, UintVal: 1, IntVal: 1})
	case "GTIGF":
		events = append(events, "ignition_off")
		ios = append(ios, IOElement{ID: 239, Size: 1, UintVal: 0, IntVal: 0})
	case "GTTOW":
		events = append(events, "towing")
	case "GTSPD":
		events = append(events, "overspeed")
	case "GTHBM":
		events = append(events, "harsh_behavior")
	}

	lastIdx := len(records) - 1
	records[lastIdx].IO = append(records[lastIdx].IO, ios...)
	records[lastIdx].Events = append(records[lastIdx].Events, events...)
	return records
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
