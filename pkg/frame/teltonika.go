package frame

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
	"time"
)

// IsSignedTeltonikaIO reports whether a Teltonika AVL IO parameter ID is defined as signed integer.
func IsSignedTeltonikaIO(id uint16) bool {
	switch id {
	case 17, 18, 19, // Accelerometer Axis X/Y/Z
		25, 26, 27, 28, // BLE Temperature #1..#4
		32,             // Engine Coolant Temperature (OBD)
		33,             // Short Fuel Trim
		38,             // Timing Advance
		39,             // Intake Air Temperature
		47,             // Commanded EGR Error
		53,             // Ambient Air Temperature
		58,             // Engine Oil Temperature
		59,             // Fuel Injection Timing
		70,             // PCB Temperature
		72, 73, 74, 75, // Dallas 1-Wire Temperature 1..4
		115,      // Engine Temperature (CAN)
		202, 204, // LLS 1/2 Temperature
		272, 275, 278, 281, // BLE Fuel Temperature #1..#4
		10800, 10801, 10802, 10803, // EYE Sensor Temperature #1..#4
		10816, 10817, 10818, 10819, // EYE Sensor Pitch #1..#4
		10820, 10821, 10822, 10823: // EYE Sensor Roll #1..#4
		return true
	default:
		return false
	}
}

// ParseTeltonikaHandshake parses a Teltonika TCP initial IMEI handshake:
// 2-byte big-endian length (0x000F) followed by 15 ASCII IMEI digits.
func ParseTeltonikaHandshake(raw []byte) (string, bool, error) {
	if len(raw) < 17 {
		return "", false, fmt.Errorf("handshake too short: %d bytes", len(raw))
	}
	ln := int(binary.BigEndian.Uint16(raw[:2]))
	if ln != 15 || len(raw) < 2+ln {
		return "", false, fmt.Errorf("invalid Teltonika IMEI length %d", ln)
	}
	imei := string(raw[2 : 2+ln])
	info, err := ValidateIMEI(imei)
	if err != nil {
		return "", false, err
	}
	return info.IMEI, info.Valid, nil
}

// BuildTeltonikaHandshakeACK builds the 1-byte TCP handshake response (0x01 accept, 0x00 reject).
func BuildTeltonikaHandshakeACK(accept bool) []byte {
	if accept {
		return []byte{0x01}
	}
	return []byte{0x00}
}

// BuildTeltonikaACK returns the 4-byte big-endian AVL record acknowledgment packet.
func BuildTeltonikaACK(numRecords uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, numRecords)
	return out
}

// BuildTeltonikaUDPACK builds the exact 7-byte Teltonika UDP channel acknowledgment packet:
// [0x00 0x05] [packet_id 2B] [0x01] [avl_packet_id 1B] [num_records 1B].
func BuildTeltonikaUDPACK(packetID uint16, avlPacketID, numRecords uint8) []byte {
	out := make([]byte, 7)
	binary.BigEndian.PutUint16(out[0:2], 5)
	binary.BigEndian.PutUint16(out[2:4], packetID)
	out[4] = 0x01
	out[5] = avlPacketID
	out[6] = numRecords
	return out
}

// BuildTeltonikaCodec12Command encodes an ASCII GPRS command (e.g. "getinfo") into a Teltonika Codec 12 frame.
func BuildTeltonikaCodec12Command(cmd string) []byte {
	return BuildTeltonikaCodec12Frame(0x05, cmd)
}

// BuildTeltonikaCodec12Frame encodes a Teltonika Codec 12 command request (0x05) or response (0x06) frame.
func BuildTeltonikaCodec12Frame(typeByte byte, text string) []byte {
	if typeByte != 0x05 && typeByte != 0x06 {
		typeByte = 0x05
	}
	cmdBytes := []byte(text)
	dataFieldLen := 1 + 1 + 1 + 4 + len(cmdBytes) + 1 // codec(1) + qty1(1) + type(1) + cmdLen(4) + cmd + qty2(1)
	frame := make([]byte, 4+4+dataFieldLen+4)
	binary.BigEndian.PutUint32(frame[4:8], uint32(dataFieldLen))
	pos := 8
	frame[pos] = 0x0C // Codec 12
	pos++
	frame[pos] = 0x01 // Quantity 1
	pos++
	frame[pos] = typeByte
	pos++
	binary.BigEndian.PutUint32(frame[pos:pos+4], uint32(len(cmdBytes)))
	pos += 4
	copy(frame[pos:], cmdBytes)
	pos += len(cmdBytes)
	frame[pos] = 0x01 // Quantity 2
	pos++
	crc := CRC16IBM(frame[8:pos])
	binary.BigEndian.PutUint32(frame[pos:pos+4], uint32(crc))
	return frame
}

// DecodeTeltonika parses Teltonika TCP Codec 8 (0x08), Codec 8 Extended (0x8E),
// Codec 16 (0x10), and Codec 12 (0x0C) binary frames.
func DecodeTeltonika(raw []byte) (*Frame, error) {
	if len(raw) < 15 {
		return nil, fmt.Errorf("teltonika packet too short (%d bytes)", len(raw))
	}
	if binary.BigEndian.Uint32(raw[0:4]) != 0 {
		return nil, fmt.Errorf("invalid Teltonika preamble: expected 00000000")
	}
	rawDataLen := binary.BigEndian.Uint32(raw[4:8])
	if rawDataLen < 3 || uint64(rawDataLen) != uint64(len(raw)-12) {
		return nil, fmt.Errorf("invalid data_field_length %d for packet size %d", rawDataLen, len(raw))
	}
	dataLen := int(rawDataLen)

	payload := raw[8 : 8+dataLen]
	actualCRC := binary.BigEndian.Uint32(raw[8+dataLen : 8+dataLen+4])
	expectedCRC := uint32(CRC16IBM(payload))
	crcOK := actualCRC == expectedCRC

	codecID, num1, records, cmd, err := decodeTeltonikaPayload(payload)
	if err != nil {
		return nil, err
	}

	fr := &Frame{
		Protocol:    teltonikaProtoName(codecID),
		CodecID:     codecID,
		CRCOK:       crcOK,
		ExpectedCRC: expectedCRC,
		ActualCRC:   actualCRC,
		Command:     cmd,
		Records:     records,
	}
	if crcOK && codecID != 0x0C && codecID != 0x0D && codecID != 0x0E {
		ack := BuildTeltonikaACK(uint32(num1))
		fr.AckBytes = ack
		fr.AckHex = strings.ToUpper(hex.EncodeToString(ack))
	}
	return fr, nil
}

// DecodeTeltonikaUDP parses Teltonika UDP AVL datagrams wrapped in the 23-byte UDP channel + IMEI header.
func DecodeTeltonikaUDP(raw []byte) (*Frame, error) {
	if len(raw) < 26 {
		return nil, fmt.Errorf("teltonika UDP packet too short (%d bytes)", len(raw))
	}
	pktLen := int(binary.BigEndian.Uint16(raw[0:2]))
	if pktLen < 24 || 2+pktLen != len(raw) {
		return nil, fmt.Errorf("invalid Teltonika UDP packet length %d for size %d", pktLen, len(raw))
	}
	if raw[4] != 0x01 {
		return nil, fmt.Errorf("invalid Teltonika UDP packet type 0x%02X", raw[4])
	}
	if imeiLen := binary.BigEndian.Uint16(raw[6:8]); imeiLen != 15 {
		return nil, fmt.Errorf("invalid Teltonika UDP IMEI length %d", imeiLen)
	}
	imei := string(raw[8:23])
	for i := 0; i < len(imei); i++ {
		if imei[i] < '0' || imei[i] > '9' {
			return nil, fmt.Errorf("invalid Teltonika UDP IMEI character %q", imei[i])
		}
	}

	packetID := binary.BigEndian.Uint16(raw[2:4])
	avlPacketID := raw[5]
	payload := raw[23 : 2+pktLen]

	codecID, num1, records, cmd, err := decodeTeltonikaPayload(payload)
	if err != nil {
		return nil, err
	}

	fr := &Frame{
		Protocol:    teltonikaProtoName(codecID),
		IMEI:        imei,
		CodecID:     codecID,
		UDPPacketID: packetID,
		UDPAVLPktID: avlPacketID,
		CRCOK:       true, // UDP transport carries no trailing CRC-16
		Command:     cmd,
		Records:     records,
	}
	if codecID != 0x0C && codecID != 0x0D && codecID != 0x0E {
		ack := BuildTeltonikaUDPACK(packetID, avlPacketID, num1)
		fr.AckBytes = ack
		fr.AckHex = strings.ToUpper(hex.EncodeToString(ack))
	}
	return fr, nil
}

func decodeTeltonikaPayload(payload []byte) (byte, uint8, []Record, *CommandFrame, error) {
	if len(payload) < 3 {
		return 0, 0, nil, nil, fmt.Errorf("teltonika payload too short (%d bytes)", len(payload))
	}
	codecID := payload[0]
	num1 := payload[1]
	num2 := payload[len(payload)-1]
	if num1 != num2 {
		return 0, 0, nil, nil, fmt.Errorf("record count mismatch: header=%d trailer=%d", num1, num2)
	}

	pos := 2
	end := len(payload) - 1

	if codecID == 0x0C || codecID == 0x0D || codecID == 0x0E {
		if num1 == 0 {
			return 0, 0, nil, nil, fmt.Errorf("codec %d quantity must be >= 1", codecID)
		}
		var firstType uint8
		var texts []string
		for i := 0; i < int(num1); i++ {
			if pos+5 > end {
				return 0, 0, nil, nil, fmt.Errorf("codec %d command %d header truncated", codecID, i)
			}
			typeByte := payload[pos]
			if typeByte != 0x05 && typeByte != 0x06 && typeByte != 0x07 {
				return 0, 0, nil, nil, fmt.Errorf("unsupported codec %d type byte 0x%02X", codecID, typeByte)
			}
			if i == 0 {
				firstType = typeByte
			}
			rawCmdLen := binary.BigEndian.Uint32(payload[pos+1 : pos+5])
			pos += 5
			if uint64(rawCmdLen) > uint64(end-pos) {
				return 0, 0, nil, nil, fmt.Errorf("codec %d command length %d exceeds payload", codecID, rawCmdLen)
			}
			cmdLen := int(rawCmdLen)
			if codecID == 0x0D && cmdLen >= 4 {
				// Codec 13 prepends a 4-byte Unix timestamp before the ASCII response.
				texts = append(texts, string(payload[pos+4:pos+cmdLen]))
			} else if codecID == 0x0E && cmdLen >= 8 {
				// Codec 14 prepends an 8-byte IMEI before the command text.
				texts = append(texts, string(payload[pos+8:pos+cmdLen]))
			} else {
				texts = append(texts, string(payload[pos:pos+cmdLen]))
			}
			pos += cmdLen
		}
		if pos != end {
			return 0, 0, nil, nil, fmt.Errorf("unexpected trailing %d bytes in codec %d payload", end-pos, codecID)
		}
		dir := "request"
		if firstType == 0x06 || firstType == 0x07 {
			dir = "response"
		}
		return codecID, num1, nil, &CommandFrame{
			Direction: dir,
			TypeByte:  firstType,
			Quantity:  num1,
			Text:      strings.Join(texts, "\n"),
		}, nil
	}

	if codecID != 0x08 && codecID != 0x8E && codecID != 0x10 {
		return 0, 0, nil, nil, fmt.Errorf("unsupported Teltonika codec 0x%02X", codecID)
	}
	if num1 == 0 {
		return 0, 0, nil, nil, fmt.Errorf("teltonika AVL codec 0x%02X record count must be >= 1", codecID)
	}

	records := make([]Record, 0, int(num1))
	for i := 0; i < int(num1); i++ {
		if pos+24 > end {
			return 0, 0, nil, nil, fmt.Errorf("record %d truncated in GNSS header", i)
		}
		tsMs := int64(binary.BigEndian.Uint64(payload[pos : pos+8]))
		pos += 8
		priority := payload[pos]
		pos++

		lonE7 := int64(int32(binary.BigEndian.Uint32(payload[pos : pos+4])))
		pos += 4
		latE7 := int64(int32(binary.BigEndian.Uint32(payload[pos : pos+4])))
		pos += 4
		altM := int32(int16(binary.BigEndian.Uint16(payload[pos : pos+2])))
		pos += 2
		angleDeg := binary.BigEndian.Uint16(payload[pos : pos+2])
		pos += 2
		sats := payload[pos]
		pos++
		speedKmh := binary.BigEndian.Uint16(payload[pos : pos+2])
		pos += 2

		rec := Record{
			TimestampMs: tsMs,
			RecordedAt:  time.UnixMilli(tsMs).UTC().Format(time.RFC3339),
			Priority:    priority,
			GNSS: GNSSElement{
				LatE7:       latE7,
				LonE7:       lonE7,
				AltitudeM:   altM,
				HeadingDeg:  angleDeg,
				SpeedKmhX10: int64(speedKmh) * 10,
				Satellites:  sats,
				FixValid:    sats > 0 && (latE7 != 0 || lonE7 != 0),
			},
		}

		twoByteIDs := codecID == 0x8E || codecID == 0x10
		readID := func() (uint16, error) {
			if twoByteIDs {
				if pos+2 > end {
					return 0, fmt.Errorf("truncated 2-byte IO ID")
				}
				v := binary.BigEndian.Uint16(payload[pos : pos+2])
				pos += 2
				return v, nil
			}
			if pos+1 > end {
				return 0, fmt.Errorf("truncated 1-byte IO ID")
			}
			v := uint16(payload[pos])
			pos++
			return v, nil
		}
		readCount := func() (int, error) {
			if codecID == 0x8E {
				if pos+2 > end {
					return 0, fmt.Errorf("truncated 2-byte IO count")
				}
				v := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
				pos += 2
				return v, nil
			}
			if pos+1 > end {
				return 0, fmt.Errorf("truncated 1-byte IO count")
			}
			v := int(payload[pos])
			pos++
			return v, nil
		}

		evID, err := readID()
		if err != nil {
			return 0, 0, nil, nil, fmt.Errorf("record %d event_io: %w", i, err)
		}
		rec.EventIOID = evID

		if codecID == 0x10 {
			if pos+1 > end {
				return 0, 0, nil, nil, fmt.Errorf("record %d missing codec 16 generation_id", i)
			}
			rec.GenerationID = payload[pos]
			pos++
		}

		totalIO, err := readCount()
		if err != nil {
			return 0, 0, nil, nil, fmt.Errorf("record %d total_io: %w", i, err)
		}

		maxPossible := 0
		if end > pos {
			maxPossible = (end - pos) / 2
		}
		capIO := totalIO
		if capIO > maxPossible {
			capIO = maxPossible
		}
		ios := make([]IOElement, 0, capIO)
		for _, width := range []int{1, 2, 4, 8} {
			cnt, err := readCount()
			if err != nil {
				return 0, 0, nil, nil, fmt.Errorf("record %d %dB group: %w", i, width, err)
			}
			for j := 0; j < cnt; j++ {
				id, err := readID()
				if err != nil {
					return 0, 0, nil, nil, err
				}
				if pos+width > end {
					return 0, 0, nil, nil, fmt.Errorf("record %d IO %d (%dB) value truncated", i, id, width)
				}
				signed := IsSignedTeltonikaIO(id)
				el := IOElement{ID: id, Size: width, Signed: signed}
				switch width {
				case 1:
					v := payload[pos]
					el.UintVal = uint64(v)
					if signed {
						el.IntVal = int64(int8(v))
					} else {
						el.IntVal = int64(v)
					}
				case 2:
					v := binary.BigEndian.Uint16(payload[pos : pos+2])
					el.UintVal = uint64(v)
					if signed {
						el.IntVal = int64(int16(v))
					} else {
						el.IntVal = int64(v)
					}
				case 4:
					v := binary.BigEndian.Uint32(payload[pos : pos+4])
					el.UintVal = uint64(v)
					if signed {
						el.IntVal = int64(int32(v))
					} else {
						el.IntVal = int64(v)
					}
				case 8:
					v := binary.BigEndian.Uint64(payload[pos : pos+8])
					el.UintVal = v
					if signed || v <= math.MaxInt64 {
						el.IntVal = int64(v)
					}
				}
				pos += width
				ios = append(ios, el)
			}
		}

		if codecID == 0x8E {
			nxCnt, err := readCount()
			if err != nil {
				return 0, 0, nil, nil, fmt.Errorf("record %d NX count: %w", i, err)
			}
			for j := 0; j < nxCnt; j++ {
				id, err := readID()
				if err != nil {
					return 0, 0, nil, nil, err
				}
				if pos+2 > end {
					return 0, 0, nil, nil, fmt.Errorf("record %d NX length truncated", i)
				}
				vLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
				pos += 2
				if pos+vLen > end {
					return 0, 0, nil, nil, fmt.Errorf("record %d NX payload (%dB) truncated", i, vLen)
				}
				rawBytes := payload[pos : pos+vLen]
				pos += vLen
				ios = append(ios, IOElement{
					ID:          id,
					Size:        vLen,
					VariableLen: true,
					BytesHex:    strings.ToUpper(hex.EncodeToString(rawBytes)),
				})
			}
		}

		if len(ios) != totalIO {
			return 0, 0, nil, nil, fmt.Errorf("record %d total_io mismatch: header=%d parsed=%d", i, totalIO, len(ios))
		}

		rec.IO = ios
		rec.Events = deriveTeltonikaEvents(rec.EventIOID, ios)
		records = append(records, rec)
	}

	if pos != end {
		return 0, 0, nil, nil, fmt.Errorf("unexpected trailing %d bytes in AVL data field", end-pos)
	}
	return codecID, num1, records, nil, nil
}

func teltonikaProtoName(codecID uint8) Protocol {
	switch codecID {
	case 0x08:
		return ProtoTeltonikaCodec8
	case 0x8E:
		return ProtoTeltonikaCodec8E
	case 0x10:
		return ProtoTeltonikaCodec16
	case 0x0C:
		return ProtoTeltonikaCodec12
	case 0x0D:
		return ProtoTeltonikaCodec13
	case 0x0E:
		return ProtoTeltonikaCodec14
	default:
		return ProtoUnknown
	}
}

func deriveTeltonikaEvents(evID uint16, ios []IOElement) []string {
	var events []string
	for _, io := range ios {
		if io.ID == 239 {
			if io.UintVal == 1 {
				events = append(events, "ignition_on")
			} else {
				events = append(events, "ignition_off")
			}
		}
		if io.ID == 246 && io.UintVal != 0 {
			events = append(events, "towing")
		}
		if io.ID == 247 && io.UintVal != 0 {
			events = append(events, "crash")
		}
		if io.ID == 253 && io.UintVal != 0 {
			events = append(events, "harsh_behavior")
		}
	}
	if evID == 255 {
		events = append(events, "overspeed")
	}
	return events
}

func ioWireUint(el IOElement) uint64 {
	if el.Signed || (el.UintVal == 0 && el.IntVal < 0) {
		return uint64(el.IntVal)
	}
	return el.UintVal
}

func encodeTeltonikaAVLBody(codecID byte, records []Record) ([]byte, error) {
	if codecID != 0x08 && codecID != 0x8E && codecID != 0x10 {
		return nil, fmt.Errorf("unsupported Teltonika AVL encoder codec 0x%02X", codecID)
	}
	if len(records) == 0 || len(records) > 255 {
		return nil, fmt.Errorf("record count must be 1..255, got %d", len(records))
	}

	var body []byte
	body = append(body, codecID, byte(len(records)))

	twoByteIDs := codecID == 0x8E || codecID == 0x10
	checkID := func(id uint16) error {
		if !twoByteIDs && id > 255 {
			return fmt.Errorf("IO ID %d exceeds Codec 8 1-byte limit (255)", id)
		}
		return nil
	}
	checkCount := func(cnt int, label string) error {
		maxCnt := 255
		if codecID == 0x8E {
			maxCnt = 65535
		}
		if cnt < 0 || cnt > maxCnt {
			return fmt.Errorf("%s count %d exceeds codec 0x%02X limit (%d)", label, cnt, codecID, maxCnt)
		}
		return nil
	}
	appendID := func(b []byte, id uint16) []byte {
		if twoByteIDs {
			return appendUint16(b, id)
		}
		return append(b, byte(id))
	}
	appendCount := func(b []byte, cnt int) []byte {
		if codecID == 0x8E {
			return appendUint16(b, uint16(cnt))
		}
		return append(b, byte(cnt))
	}

	for _, r := range records {
		if err := checkID(r.EventIOID); err != nil {
			return nil, fmt.Errorf("event_io_id: %w", err)
		}
		var hdr [24]byte
		binary.BigEndian.PutUint64(hdr[0:8], uint64(r.TimestampMs))
		hdr[8] = r.Priority
		binary.BigEndian.PutUint32(hdr[9:13], uint32(int32(r.GNSS.LonE7)))
		binary.BigEndian.PutUint32(hdr[13:17], uint32(int32(r.GNSS.LatE7)))
		binary.BigEndian.PutUint16(hdr[17:19], uint16(int16(r.GNSS.AltitudeM)))
		binary.BigEndian.PutUint16(hdr[19:21], r.GNSS.HeadingDeg)
		hdr[21] = r.GNSS.Satellites
		spd := uint16(r.GNSS.SpeedKmhX10 / 10)
		binary.BigEndian.PutUint16(hdr[22:24], spd)
		body = append(body, hdr[:]...)

		var g1, g2, g4, g8, gx []IOElement
		for _, el := range r.IO {
			if err := checkID(el.ID); err != nil {
				return nil, err
			}
			if el.VariableLen || el.BytesHex != "" {
				if codecID != 0x8E {
					return nil, fmt.Errorf("NX variable-length IO %d requires Codec 8 Extended", el.ID)
				}
				gx = append(gx, el)
				continue
			}
			switch el.Size {
			case 1:
				g1 = append(g1, el)
			case 2:
				g2 = append(g2, el)
			case 4:
				g4 = append(g4, el)
			case 8:
				g8 = append(g8, el)
			case 0:
				if codecID == 0x8E {
					gx = append(gx, el)
				}
			}
		}
		total := len(g1) + len(g2) + len(g4) + len(g8) + len(gx)
		if err := checkCount(total, "total_io"); err != nil {
			return nil, err
		}
		for _, chk := range []struct {
			cnt   int
			label string
		}{
			{len(g1), "1B"}, {len(g2), "2B"}, {len(g4), "4B"}, {len(g8), "8B"}, {len(gx), "NX"},
		} {
			if err := checkCount(chk.cnt, chk.label); err != nil {
				return nil, err
			}
		}
		body = appendID(body, r.EventIOID)
		if codecID == 0x10 {
			body = append(body, r.GenerationID)
		}
		body = appendCount(body, total)

		body = appendCount(body, len(g1))
		for _, el := range g1 {
			body = appendID(body, el.ID)
			body = append(body, byte(ioWireUint(el)))
		}
		body = appendCount(body, len(g2))
		for _, el := range g2 {
			body = appendID(body, el.ID)
			body = appendUint16(body, uint16(ioWireUint(el)))
		}
		body = appendCount(body, len(g4))
		for _, el := range g4 {
			body = appendID(body, el.ID)
			body = appendUint32(body, uint32(ioWireUint(el)))
		}
		body = appendCount(body, len(g8))
		for _, el := range g8 {
			body = appendID(body, el.ID)
			body = appendUint64(body, ioWireUint(el))
		}
		if codecID == 0x8E {
			body = appendCount(body, len(gx))
			for _, el := range gx {
				rawB, err := hex.DecodeString(el.BytesHex)
				if err != nil {
					return nil, fmt.Errorf("invalid NX hex for IO %d: %w", el.ID, err)
				}
				body = appendID(body, el.ID)
				body = appendUint16(body, uint16(len(rawB)))
				body = append(body, rawB...)
			}
		}
	}
	body = append(body, byte(len(records)))
	return body, nil
}

func wrapTeltonikaTCP(body []byte) []byte {
	out := make([]byte, 8+len(body)+4)
	binary.BigEndian.PutUint32(out[4:8], uint32(len(body)))
	copy(out[8:], body)
	crc := CRC16IBM(body)
	binary.BigEndian.PutUint32(out[8+len(body):], uint32(crc))
	return out
}

// EncodeTeltonikaCodec8 serializes records into a valid Teltonika Codec 8 TCP packet with CRC-16/IBM.
func EncodeTeltonikaCodec8(records []Record) ([]byte, error) {
	body, err := encodeTeltonikaAVLBody(0x08, records)
	if err != nil {
		return nil, err
	}
	return wrapTeltonikaTCP(body), nil
}

// EncodeTeltonikaCodec8E serializes records into a valid Teltonika Codec 8 Extended TCP packet with CRC-16/IBM.
func EncodeTeltonikaCodec8E(records []Record) ([]byte, error) {
	body, err := encodeTeltonikaAVLBody(0x8E, records)
	if err != nil {
		return nil, err
	}
	return wrapTeltonikaTCP(body), nil
}

// EncodeTeltonikaCodec16 serializes records into a valid Teltonika Codec 16 TCP packet with CRC-16/IBM.
func EncodeTeltonikaCodec16(records []Record) ([]byte, error) {
	body, err := encodeTeltonikaAVLBody(0x10, records)
	if err != nil {
		return nil, err
	}
	return wrapTeltonikaTCP(body), nil
}

// EncodeTeltonikaUDP serializes records into a Teltonika UDP AVL datagram with the 23-byte UDP channel + IMEI header.
func EncodeTeltonikaUDP(packetID uint16, avlPacketID uint8, imei string, codecID byte, records []Record) ([]byte, error) {
	if codecID == 0 {
		codecID = 0x8E
	}
	cleanIMEI := strings.TrimSpace(imei)
	if len(cleanIMEI) != 15 {
		return nil, fmt.Errorf("IMEI must be 15 digits, got %d", len(cleanIMEI))
	}
	for i := 0; i < 15; i++ {
		if cleanIMEI[i] < '0' || cleanIMEI[i] > '9' {
			return nil, fmt.Errorf("IMEI contains non-digit %q", cleanIMEI[i])
		}
	}
	body, err := encodeTeltonikaAVLBody(codecID, records)
	if err != nil {
		return nil, err
	}
	pktLen := 2 + 1 + 1 + 2 + 15 + len(body)
	out := make([]byte, 2+pktLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(pktLen))
	binary.BigEndian.PutUint16(out[2:4], packetID)
	out[4] = 0x01
	out[5] = avlPacketID
	binary.BigEndian.PutUint16(out[6:8], 15)
	copy(out[8:23], []byte(cleanIMEI))
	copy(out[23:], body)
	return out, nil
}

func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func appendUint32(b []byte, v uint32) []byte {
	return append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func appendUint64(b []byte, v uint64) []byte {
	return append(b,
		byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
		byte(v>>24), byte(v>>16), byte(v>>8), byte(v),
	)
}
