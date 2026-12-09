package frame

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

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

// BuildTeltonikaCodec12Command encodes an ASCII GPRS command (e.g. "getinfo") into a Teltonika Codec 12 frame.
func BuildTeltonikaCodec12Command(cmd string) []byte {
	cmdBytes := []byte(cmd)
	dataFieldLen := 1 + 1 + 1 + 4 + len(cmdBytes) + 1 // codec(1) + qty1(1) + type(1) + cmdLen(4) + cmd + qty2(1)
	frame := make([]byte, 4+4+dataFieldLen+4)
	binary.BigEndian.PutUint32(frame[4:8], uint32(dataFieldLen))
	pos := 8
	frame[pos] = 0x0C // Codec 12
	pos++
	frame[pos] = 0x01 // Quantity 1
	pos++
	frame[pos] = 0x05 // Type: command request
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

// DecodeTeltonika parses Teltonika Codec 8 (0x08), Codec 8 Extended (0x8E),
// Codec 16 (0x10), and Codec 12 (0x0C) binary frames.
func DecodeTeltonika(raw []byte) (*Frame, error) {
	if len(raw) < 15 {
		return nil, fmt.Errorf("teltonika packet too short (%d bytes)", len(raw))
	}
	if binary.BigEndian.Uint32(raw[0:4]) != 0 {
		return nil, fmt.Errorf("invalid Teltonika preamble: expected 00000000")
	}
	dataLen := int(binary.BigEndian.Uint32(raw[4:8]))
	if dataLen < 3 || 8+dataLen+4 > len(raw) {
		return nil, fmt.Errorf("invalid data_field_length %d for packet size %d", dataLen, len(raw))
	}

	payload := raw[8 : 8+dataLen]
	actualCRC := binary.BigEndian.Uint32(raw[8+dataLen : 8+dataLen+4])
	expectedCRC := uint32(CRC16IBM(payload))
	crcOK := actualCRC == expectedCRC

	codecID := payload[0]
	num1 := payload[1]
	num2 := payload[len(payload)-1]
	if num1 != num2 {
		return nil, fmt.Errorf("record count mismatch: header=%d trailer=%d", num1, num2)
	}

	fr := &Frame{
		Protocol:    teltonikaProtoName(codecID),
		CodecID:     codecID,
		CRCOK:       crcOK,
		ExpectedCRC: expectedCRC,
		ActualCRC:   actualCRC,
	}

	if codecID == 0x0C {
		if len(payload) < 8 {
			return nil, fmt.Errorf("codec 12 payload too short")
		}
		typeByte := payload[2]
		cmdLen := int(binary.BigEndian.Uint32(payload[3:7]))
		if 7+cmdLen+1 > len(payload) {
			return nil, fmt.Errorf("codec 12 command length %d exceeds payload", cmdLen)
		}
		dir := "request"
		if typeByte == 0x06 {
			dir = "response"
		}
		fr.Command = &CommandFrame{
			Direction: dir,
			TypeByte:  typeByte,
			Quantity:  num1,
			Text:      string(payload[7 : 7+cmdLen]),
		}
		fr.AckHex = strings.ToUpper(hex.EncodeToString(BuildTeltonikaACK(uint32(num1))))
		return fr, nil
	}

	if codecID != 0x08 && codecID != 0x8E && codecID != 0x10 {
		return nil, fmt.Errorf("unsupported Teltonika codec 0x%02X", codecID)
	}

	pos := 2
	end := len(payload) - 1
	records := make([]Record, 0, int(num1))

	for i := 0; i < int(num1); i++ {
		if pos+24 > end {
			return nil, fmt.Errorf("record %d truncated in GNSS header", i)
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
			return nil, fmt.Errorf("record %d event_io: %w", i, err)
		}
		rec.EventIOID = evID

		if codecID == 0x10 {
			if pos+1 > end {
				return nil, fmt.Errorf("record %d missing codec 16 generation_id", i)
			}
			rec.GenerationID = payload[pos]
			pos++
		}

		totalIO, err := readCount()
		if err != nil {
			return nil, fmt.Errorf("record %d total_io: %w", i, err)
		}

		ios := make([]IOElement, 0, totalIO)
		for _, width := range []int{1, 2, 4, 8} {
			cnt, err := readCount()
			if err != nil {
				return nil, fmt.Errorf("record %d %dB group: %w", i, width, err)
			}
			for j := 0; j < cnt; j++ {
				id, err := readID()
				if err != nil {
					return nil, err
				}
				if pos+width > end {
					return nil, fmt.Errorf("record %d IO %d (%dB) value truncated", i, id, width)
				}
				el := IOElement{ID: id, Size: width}
				switch width {
				case 1:
					v := payload[pos]
					el.UintVal = uint64(v)
					el.IntVal = int64(int8(v))
				case 2:
					v := binary.BigEndian.Uint16(payload[pos : pos+2])
					el.UintVal = uint64(v)
					el.IntVal = int64(int16(v))
				case 4:
					v := binary.BigEndian.Uint32(payload[pos : pos+4])
					el.UintVal = uint64(v)
					el.IntVal = int64(int32(v))
				case 8:
					v := binary.BigEndian.Uint64(payload[pos : pos+8])
					el.UintVal = v
					el.IntVal = int64(v)
				}
				pos += width
				ios = append(ios, el)
			}
		}

		if codecID == 0x8E {
			nxCnt, err := readCount()
			if err != nil {
				return nil, fmt.Errorf("record %d NX count: %w", i, err)
			}
			for j := 0; j < nxCnt; j++ {
				id, err := readID()
				if err != nil {
					return nil, err
				}
				if pos+2 > end {
					return nil, fmt.Errorf("record %d NX length truncated", i)
				}
				vLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
				pos += 2
				if pos+vLen > end {
					return nil, fmt.Errorf("record %d NX payload (%dB) truncated", i, vLen)
				}
				rawBytes := payload[pos : pos+vLen]
				pos += vLen
				ios = append(ios, IOElement{
					ID:       id,
					Size:     vLen,
					BytesHex: strings.ToUpper(hex.EncodeToString(rawBytes)),
				})
			}
		}

		rec.IO = ios
		rec.Events = deriveTeltonikaEvents(rec.EventIOID, ios)
		records = append(records, rec)
	}

	if pos != end {
		return nil, fmt.Errorf("unexpected trailing %d bytes in AVL data field", end-pos)
	}

	fr.Records = records
	fr.AckHex = strings.ToUpper(hex.EncodeToString(BuildTeltonikaACK(uint32(num1))))
	return fr, nil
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

// EncodeTeltonikaCodec8E serializes records into a valid Teltonika Codec 8 Extended packet with CRC-16/IBM.
func EncodeTeltonikaCodec8E(records []Record) ([]byte, error) {
	if len(records) == 0 || len(records) > 255 {
		return nil, fmt.Errorf("record count must be 1..255, got %d", len(records))
	}
	var body []byte
	body = append(body, 0x8E, byte(len(records)))

	for _, r := range records {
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
			switch el.Size {
			case 1:
				g1 = append(g1, el)
			case 2:
				g2 = append(g2, el)
			case 4:
				g4 = append(g4, el)
			case 8:
				g8 = append(g8, el)
			default:
				if el.BytesHex != "" {
					gx = append(gx, el)
				}
			}
		}
		total := len(g1) + len(g2) + len(g4) + len(g8) + len(gx)
		body = appendUint16(body, r.EventIOID)
		body = appendUint16(body, uint16(total))

		body = appendUint16(body, uint16(len(g1)))
		for _, el := range g1 {
			body = appendUint16(body, el.ID)
			body = append(body, byte(el.UintVal))
		}
		body = appendUint16(body, uint16(len(g2)))
		for _, el := range g2 {
			body = appendUint16(body, el.ID)
			body = appendUint16(body, uint16(el.UintVal))
		}
		body = appendUint16(body, uint16(len(g4)))
		for _, el := range g4 {
			body = appendUint16(body, el.ID)
			body = appendUint32(body, uint32(el.UintVal))
		}
		body = appendUint16(body, uint16(len(g8)))
		for _, el := range g8 {
			body = appendUint16(body, el.ID)
			body = appendUint64(body, el.UintVal)
		}
		body = appendUint16(body, uint16(len(gx)))
		for _, el := range gx {
			rawB, err := hex.DecodeString(el.BytesHex)
			if err != nil {
				return nil, fmt.Errorf("invalid NX hex for IO %d: %w", el.ID, err)
			}
			body = appendUint16(body, el.ID)
			body = appendUint16(body, uint16(len(rawB)))
			body = append(body, rawB...)
		}
	}
	body = append(body, byte(len(records)))

	out := make([]byte, 8+len(body)+4)
	binary.BigEndian.PutUint32(out[4:8], uint32(len(body)))
	copy(out[8:], body)
	crc := CRC16IBM(body)
	binary.BigEndian.PutUint32(out[8+len(body):], uint32(crc))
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
