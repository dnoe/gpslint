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
	if strings.ContainsAny(s, "\r\n") {
		return nil, fmt.Errorf("queclink frame contains embedded newline")
	}
	if !strings.HasSuffix(s, "$") {
		return nil, fmt.Errorf("queclink frame must end with '$'")
	}
	body := strings.TrimSuffix(s, "$")
	if strings.Contains(body, "$") {
		return nil, fmt.Errorf("queclink frame contains multiple '$' delimiters")
	}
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
	if imei == "" {
		return nil, fmt.Errorf("queclink frame missing device IMEI/ID")
	}
	countHex := strings.TrimSpace(fields[len(fields)-1])
	if len(countHex) != 4 || !isHexAll(countHex) {
		return nil, fmt.Errorf("queclink frame invalid 4-hex count %q", countHex)
	}
	sendTimeStr := strings.TrimSpace(fields[len(fields)-2])
	if len(sendTimeStr) != 14 || !allDigits(sendTimeStr) {
		return nil, fmt.Errorf("queclink frame invalid 14-digit send time %q", sendTimeStr)
	}
	if _, err := time.Parse("20060102150405", sendTimeStr); err != nil {
		return nil, fmt.Errorf("queclink frame unparseable send time %q", sendTimeStr)
	}
	if (reportType == "GTFRI" || reportType == "GTERI") && len(fields) < 20 {
		return nil, fmt.Errorf("queclink %s packet too short (%d fields, need >= 20)", reportType, len(fields))
	}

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
		redFields := append([]string(nil), fields...)
		if len(redFields) > 3 && strings.TrimSpace(redFields[3]) != "" {
			redFields[3] = "REDACTED"
		}
		fr.Command = &CommandFrame{
			Direction: "response",
			Quantity:  1,
			Text:      strings.Join(redFields, ",") + "$",
		}
		return fr, nil
	}

	fr.Records = extractQueclinkRecords(reportType, fields)
	return fr, nil
}

func isQueclinkGNSSTupleAt(fields []string, tsIdx int) (latE7, lonE7 int64, t time.Time, ok bool) {
	if tsIdx < 10 || tsIdx >= len(fields)-2 {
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

func isQueclinkNoFixAt(fields []string, ptStart int) bool {
	if ptStart < 4 || ptStart+6 >= len(fields)-2 {
		return false
	}
	lonStr := strings.TrimSpace(fields[ptStart+4])
	latStr := strings.TrimSpace(fields[ptStart+5])
	tsStr := strings.TrimSpace(fields[ptStart+6])
	if lonStr == "" && latStr == "" && tsStr == "" {
		return true
	}
	return false
}

func isHexAll(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isHexShort(s string) bool {
	if len(s) == 0 || len(s) > 2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func parseQueclinkSendTime(fields []string) time.Time {
	sentStr := strings.TrimSpace(fields[len(fields)-2])
	if len(sentStr) == 14 && allDigits(sentStr) {
		if parsed, err := time.Parse("20060102150405", sentStr); err == nil {
			return parsed.UTC()
		}
	}
	return time.Unix(0, 0).UTC()
}

func buildQueclinkGNSSRecord(fields []string, tsIdx int, latE7, lonE7 int64, ts time.Time) Record {
	altScaled, errAlt := ParseDecimalScaled(fields[tsIdx-3], 0)
	hdg, _ := strconv.Atoi(strings.TrimSpace(fields[tsIdx-4]))
	spdX10, _ := ParseDecimalScaled(fields[tsIdx-5], 1)
	hdopX10, _ := ParseDecimalScaled(fields[tsIdx-6], 1)

	altM := int32(0)
	if errAlt == nil {
		altM = int32(altScaled)
	}
	if hdg < 0 || hdg > 360 {
		hdg = 0
	}

	return Record{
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
	}
}

func extractQueclinkRecords(reportType string, fields []string) []Record {
	var records []Record
	sendTime := parseQueclinkSendTime(fields)
	mileageIdx := -1

	// Structured multi-point GTFRI / GTERI parsing using Number + deterministic point stride (12 or 11).
	// GV-series GTERI inserts an 8-hex ERI mask at fields[4] (Number at fields[8]);
	// GL-series GTFRI omits ExtPowerVoltage (Number at fields[6]).
	if (reportType == "GTFRI" || reportType == "GTERI") && len(fields) >= 20 {
		numIdx := 7
		if reportType == "GTERI" && len(fields) > 8 && len(strings.TrimSpace(fields[4])) == 8 && isHexAll(strings.TrimSpace(fields[4])) {
			numIdx = 8
		} else if reportType == "GTFRI" {
			if _, err := strconv.Atoi(strings.TrimSpace(fields[7])); err != nil {
				if _, err6 := strconv.Atoi(strings.TrimSpace(fields[6])); err6 == nil {
					numIdx = 6
				}
			}
		}
		ptBase := numIdx + 1
		if numPts, err := strconv.Atoi(strings.TrimSpace(fields[numIdx])); err == nil && numPts >= 1 && numPts <= 64 {
			chosenStride := 0
			for _, stride := range []int{12, 11} {
				endOff := ptBase + numPts*stride
				if endOff > len(fields)-4 {
					continue
				}
				if numPts == 1 && stride == 12 {
					if len(fields)-endOff < 6 {
						continue
					}
					reserved := strings.TrimSpace(fields[ptBase+11])
					if reserved != "" && !isHexShort(reserved) {
						continue
					}
				}
				allMatch := true
				for p := 0; p < numPts; p++ {
					ptStart := ptBase + p*stride
					if _, _, _, ok := isQueclinkGNSSTupleAt(fields, ptStart+6); ok {
						continue
					}
					if isQueclinkNoFixAt(fields, ptStart) {
						continue
					}
					allMatch = false
					break
				}
				if allMatch {
					chosenStride = stride
					break
				}
			}
			if chosenStride > 0 {
				for p := 0; p < numPts; p++ {
					ptStart := ptBase + p*chosenStride
					if latE7, lonE7, ts, ok := isQueclinkGNSSTupleAt(fields, ptStart+6); ok {
						records = append(records, buildQueclinkGNSSRecord(fields, ptStart+6, latE7, lonE7, ts))
					} else {
						records = append(records, Record{
							TimestampMs: sendTime.UnixMilli(),
							RecordedAt:  sendTime.Format(time.RFC3339),
							GNSS:        GNSSElement{FixValid: false},
						})
					}
				}
				mileageIdx = ptBase + numPts*chosenStride
			}
		}
	}

	// Generic GNSS tuple fallback for other report types or custom layouts:
	// HDOP,Speed,Azimuth,Altitude,Longitude,Latitude,YYYYMMDDHHMMSS
	if len(records) == 0 {
		for i := 10; i < len(fields)-2; i++ {
			latE7, lonE7, ts, ok := isQueclinkGNSSTupleAt(fields, i)
			if !ok {
				continue
			}
			records = append(records, buildQueclinkGNSSRecord(fields, i, latE7, lonE7, ts))
			// Skip ahead past the trailing cell IDs to avoid overlapping matches.
			i += 4
		}
	}

	if len(records) == 0 {
		// Indoor / no-fix report: use Send Time at fields[len-2] and mark FixValid=false.
		records = append(records, Record{
			TimestampMs: sendTime.UnixMilli(),
			RecordedAt:  sendTime.Format(time.RFC3339),
			GNSS:        GNSSElement{FixValid: false},
		})
	}

	// Extract common trailing battery/odometer/status/GTERI mask metadata onto records.
	var ios []IOElement
	var events []string
	if (reportType == "GTFRI" || reportType == "GTERI") && len(fields) >= 20 {
		statusIdx := len(fields) - 3
		batIdx := len(fields) - 4
		if reportType == "GTERI" && len(strings.TrimSpace(fields[statusIdx])) != 6 {
			// GTERI can append peripheral fields (1-Wire/CAN/BLE) after status before Send Time.
			statusIdx = -1
			batIdx = -1
			for i := len(fields) - 3; i > mileageIdx && i >= 10; i-- {
				cand := strings.TrimSpace(fields[i])
				if len(cand) == 6 && isHexAll(cand) {
					statusIdx = i
					batIdx = i - 1
					break
				}
			}
		}
		if batIdx >= 0 && batIdx < len(fields) {
			if bat, err := strconv.ParseUint(strings.TrimSpace(fields[batIdx]), 10, 64); err == nil && bat <= 100 {
				ios = append(ios, IOElement{ID: 113, Size: 1, UintVal: bat, IntVal: int64(bat)})
			}
		}
		if mileageIdx > 0 && mileageIdx < len(fields)-4 {
			cand := strings.TrimSpace(fields[mileageIdx])
			if cand != "" {
				if odoKmX10, err := ParseDecimalScaled(cand, 1); err == nil && odoKmX10 >= 0 {
					odoM := odoKmX10 * 100
					ios = append(ios, IOElement{ID: 16, Size: 4, UintVal: uint64(odoM), IntVal: odoM})
				}
			}
		}
		statusHex := ""
		if statusIdx >= 0 && statusIdx < len(fields) {
			statusHex = strings.TrimSpace(fields[statusIdx])
		}
		if len(statusHex) == 6 {
			if statusVal, err := strconv.ParseUint(statusHex, 16, 32); err == nil {
				state := uint8(statusVal >> 16)
				switch state {
				case 0x41:
					ios = append(ios, IOElement{ID: 239, Size: 1, UintVal: 1, IntVal: 1}, IOElement{ID: 240, Size: 1, UintVal: 0, IntVal: 0})
					events = append(events, "ignition_on")
				case 0x42:
					ios = append(ios, IOElement{ID: 239, Size: 1, UintVal: 1, IntVal: 1}, IOElement{ID: 240, Size: 1, UintVal: 1, IntVal: 1})
					events = append(events, "ignition_on")
				case 0x21, 0x11:
					ios = append(ios, IOElement{ID: 239, Size: 1, UintVal: 0, IntVal: 0}, IOElement{ID: 240, Size: 1, UintVal: 0, IntVal: 0})
					events = append(events, "ignition_off")
				case 0x22, 0x12:
					ios = append(ios, IOElement{ID: 239, Size: 1, UintVal: 0, IntVal: 0}, IOElement{ID: 240, Size: 1, UintVal: 1, IntVal: 1})
					events = append(events, "ignition_off")
				}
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
