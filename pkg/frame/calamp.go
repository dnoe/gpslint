package frame

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// BuildCalAmpACK constructs an LMDirect Type-2 Service ACK (service_type=2, message_type=1)
// mirroring the inbound mobile ID options header and sequence number.
func BuildCalAmpACK(optsRaw []byte, seq uint16, origMsgType byte) []byte {
	out := make([]byte, len(optsRaw)+10)
	copy(out, optsRaw)
	pos := len(optsRaw)
	out[pos] = 0x02   // Response / Acknowledged Reply
	out[pos+1] = 0x01 // ACK message type
	binary.BigEndian.PutUint16(out[pos+2:pos+4], seq)
	out[pos+4] = origMsgType
	out[pos+5] = 0x00 // Ack status OK
	// Remaining 4 bytes reserved / zeroed
	return out
}

type byteSpan struct {
	offset int
	length int
}

type calAmpOptions struct {
	pos           int
	mobileIDBytes []byte
	mobileIDType  uint8
	hasType       bool
	idOffset      int
	idLen         int
	authOffset    int
	authLen       int
	extSensitive  []byteSpan
}

func parseCalAmpOptions(raw []byte) (calAmpOptions, bool, error) {
	var out calAmpOptions
	if len(raw) == 0 {
		return out, true, fmt.Errorf("calamp packet empty")
	}
	if raw[0]&0x80 == 0 {
		return out, false, fmt.Errorf("calamp options bit 7 (0x80) not set")
	}
	opts := raw[0]
	pos := 1

	// LMDirect options appear in ascending bit order 0..5, followed by Bit 6 (Options Extension).
	if opts&0x01 != 0 { // Mobile ID present
		if pos >= len(raw) {
			return out, true, fmt.Errorf("truncated mobile_id length")
		}
		idLen := int(raw[pos])
		pos++
		if pos+idLen > len(raw) {
			return out, true, fmt.Errorf("truncated mobile_id bytes")
		}
		out.idOffset = pos
		out.idLen = idLen
		out.mobileIDBytes = raw[pos : pos+idLen]
		pos += idLen
	}
	if opts&0x02 != 0 { // Mobile ID Type present
		if pos >= len(raw) {
			return out, true, fmt.Errorf("truncated mobile_id_type length")
		}
		tLen := int(raw[pos])
		pos++
		if pos+tLen > len(raw) {
			return out, true, fmt.Errorf("truncated mobile_id_type bytes")
		}
		if tLen == 1 {
			out.mobileIDType = raw[pos]
			out.hasType = true
		}
		pos += tLen
	}
	if opts&0x04 != 0 { // Auth Word present
		if pos >= len(raw) {
			return out, true, fmt.Errorf("truncated option 0x04")
		}
		aLen := int(raw[pos])
		pos++
		if pos+aLen > len(raw) {
			return out, true, fmt.Errorf("truncated option 0x04 bytes")
		}
		out.authOffset = pos
		out.authLen = aLen
		pos += aLen
	}
	for _, flag := range []byte{0x08, 0x10, 0x20} {
		if opts&flag != 0 {
			if pos >= len(raw) {
				return out, true, fmt.Errorf("truncated option 0x%02X", flag)
			}
			fLen := int(raw[pos])
			pos++
			if pos+fLen > len(raw) {
				return out, true, fmt.Errorf("truncated option 0x%02X bytes", flag)
			}
			if fLen > 0 {
				out.extSensitive = append(out.extSensitive, byteSpan{offset: pos, length: fLen})
			}
			pos += fLen
		}
	}

	// Bit 6 (0x40): length-prefixed option extension bitmask bytes + TLVs.
	hasExt := opts&0x40 != 0
	for depth := 0; hasExt; depth++ {
		if depth >= 8 {
			return out, false, fmt.Errorf("calamp option extension depth exceeded")
		}
		if pos >= len(raw) {
			return out, true, fmt.Errorf("truncated option extension length")
		}
		extLen := int(raw[pos])
		pos++
		if extLen == 0 {
			return out, false, fmt.Errorf("invalid empty option extension")
		}
		if pos+extLen > len(raw) {
			return out, true, fmt.Errorf("truncated option extension bytes")
		}
		extMaskBytes := raw[pos : pos+extLen]
		pos += extLen
		for _, extMask := range extMaskBytes {
			for _, flag := range []byte{0x01, 0x02, 0x04, 0x08, 0x10, 0x20} {
				if extMask&flag != 0 {
					if pos >= len(raw) {
						return out, true, fmt.Errorf("truncated ext option 0x%02X", flag)
					}
					fLen := int(raw[pos])
					pos++
					if pos+fLen > len(raw) {
						return out, true, fmt.Errorf("truncated ext option 0x%02X bytes", flag)
					}
					if fLen > 0 {
						out.extSensitive = append(out.extSensitive, byteSpan{offset: pos, length: fLen})
					}
					pos += fLen
				}
			}
		}
		hasExt = (extMaskBytes[len(extMaskBytes)-1] & 0x40) != 0
	}

	out.pos = pos
	return out, false, nil
}

// unwrapCalAmpModeA strips a valid 2-byte big-endian TCP length prefix when present.
func unwrapCalAmpModeA(wire []byte) ([]byte, bool) {
	if len(wire) >= 9 && wire[0]&0x80 == 0 {
		declared := int(binary.BigEndian.Uint16(wire[0:2]))
		if declared >= 7 && declared == len(wire)-2 && wire[2]&0x80 != 0 {
			return wire[2:], true
		}
	}
	return wire, false
}

// ExtractCalAmpAuthWord extracts the LMDirect Bit 2 (0x04) Authentication Word if present.
func ExtractCalAmpAuthWord(raw []byte) string {
	inner, _ := unwrapCalAmpModeA(raw)
	o, _, err := parseCalAmpOptions(inner)
	if err != nil || o.authLen <= 0 || o.authOffset+o.authLen > len(inner) {
		return ""
	}
	return strings.TrimSpace(string(inner[o.authOffset : o.authOffset+o.authLen]))
}

// DecodeCalAmpBCD decodes CalAmp packed BCD identifiers (trailing-0xF, leading-0, or general BCD).
func DecodeCalAmpBCD(b []byte) (deviceID, imei string, ok bool) {
	if len(b) == 8 {
		if dec, err := DecodeIMEIBCD(b); err == nil {
			return dec, dec, true
		}
	}
	if len(b) == 0 {
		return "", "", false
	}
	var digits []byte
	seenPad := false
	for _, v := range b {
		hi := (v >> 4) & 0x0F
		lo := v & 0x0F
		for _, nib := range []byte{hi, lo} {
			if nib == 0x0F {
				seenPad = true
				continue
			}
			if seenPad || nib > 9 {
				return "", "", false
			}
			digits = append(digits, '0'+nib)
		}
	}
	if len(digits) == 0 {
		return "", "", false
	}
	deviceID = string(digits)
	if len(deviceID) == 15 {
		imei = deviceID
	}
	return deviceID, imei, true
}

// CalAmpFrameLen determines the next complete LMDirect frame in a TCP byte stream,
// supporting both 2-byte big-endian length-prefixed frames and raw back-to-back LMDirect frames.
func CalAmpFrameLen(acc []byte) (frameLen int, headerPrefixLen int, needMore bool, err error) {
	if len(acc) == 0 {
		return 0, 0, true, nil
	}
	// Mode A: 2-byte big-endian TCP length prefix
	if acc[0]&0x80 == 0 {
		if len(acc) < 3 {
			return 0, 0, true, nil
		}
		declared := int(binary.BigEndian.Uint16(acc[0:2]))
		if declared < 7 || acc[2]&0x80 == 0 {
			return 0, 0, false, fmt.Errorf("invalid CalAmp TCP length prefix %d", declared)
		}
		if len(acc) < 2+declared {
			return declared, 2, true, nil
		}
		return declared, 2, false, nil
	}

	// Mode B: Raw LMDirect frame
	o, need, err := parseCalAmpOptions(acc)
	if need {
		return 0, 0, true, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	if o.pos+4 > len(acc) {
		return 0, 0, true, nil
	}
	msgType := acc[o.pos+1]
	payloadStart := o.pos + 4
	switch msgType {
	case 0: // Null heartbeat (options + 4B header)
		return payloadStart, 0, false, nil
	case 1: // ACK/NAK (6B body)
		if len(acc) < payloadStart+6 {
			return 0, 0, true, nil
		}
		return payloadStart + 6, 0, false, nil
	case 10: // Mini Event Report (19B body)
		if len(acc) < payloadStart+19 {
			return 0, 0, true, nil
		}
		return payloadStart + 19, 0, false, nil
	case 2: // Event Report (38B core + 2B Accums/Spare + optional accumulators)
		if len(acc) < payloadStart+40 {
			return 0, 0, true, nil
		}
		accCount := int(acc[payloadStart+38] & 0x3F)
		total := payloadStart + 40 + accCount*4
		if len(acc) < total {
			return 0, 0, true, nil
		}
		return total, 0, false, nil
	case 8: // Locate Report (36B core + 2B Accums/Spare + optional accumulators)
		if len(acc) < payloadStart+38 {
			return 0, 0, true, nil
		}
		accCount := int(acc[payloadStart+36] & 0x3F)
		total := payloadStart + 38 + accCount*4
		if len(acc) < total {
			return 0, 0, true, nil
		}
		return total, 0, false, nil
	default: // Mode B cannot safely frame variable-length types such as Type 3 ID Report
		return 0, 0, false, fmt.Errorf("calamp Mode B TCP framing unsupported for message type %d; use 2-byte Mode A length prefix", msgType)
	}
}

// DecodeCalAmp parses CalAmp LMDirect UDP/TCP packets (options header + 4B message header + Event/ID/Locate/Mini Event report),
// supporting both raw LMDirect payloads and Mode A 2-byte big-endian TCP length-prefixed frames.
func DecodeCalAmp(raw []byte) (*Frame, error) {
	inner, modeA := unwrapCalAmpModeA(raw)
	if len(inner) < 7 {
		return nil, fmt.Errorf("calamp packet too short (%d bytes)", len(raw))
	}
	raw = inner
	o, _, err := parseCalAmpOptions(raw)
	if err != nil {
		return nil, err
	}
	pos := o.pos
	mobileIDBytes := o.mobileIDBytes
	mobileIDType := o.mobileIDType
	hasType := o.hasType

	var deviceID string
	var imei string
	if len(mobileIDBytes) > 0 {
		switch {
		case hasType && mobileIDType == 4:
			deviceID = strings.TrimSpace(string(mobileIDBytes))
		case len(mobileIDBytes) == 15 && allDigits(string(mobileIDBytes)):
			deviceID = string(mobileIDBytes)
		case len(mobileIDBytes) == 8:
			if dec, err := DecodeIMEIBCD(mobileIDBytes); err == nil {
				deviceID = dec
			} else if dID, _, ok := DecodeCalAmpBCD(mobileIDBytes); ok {
				deviceID = dID
			} else {
				deviceID = strings.ToUpper(hex.EncodeToString(mobileIDBytes))
			}
		default:
			if dID, _, ok := DecodeCalAmpBCD(mobileIDBytes); ok {
				deviceID = dID
			} else {
				deviceID = strings.ToUpper(hex.EncodeToString(mobileIDBytes))
			}
		}
		if hasType {
			if mobileIDType == 2 || (mobileIDType == 4 && len(deviceID) == 15 && allDigits(deviceID)) {
				imei = deviceID
			}
		} else if len(deviceID) == 15 && allDigits(deviceID) {
			imei = deviceID
		}
	}

	optsRaw := raw[:pos]
	if pos+4 > len(raw) {
		return nil, fmt.Errorf("calamp missing 4-byte message header")
	}
	serviceType := raw[pos]
	if serviceType > 2 {
		return nil, fmt.Errorf("invalid calamp service type %d (expected 0..2)", serviceType)
	}
	msgType := raw[pos+1]
	seq := binary.BigEndian.Uint16(raw[pos+2 : pos+4])
	pos += 4

	var ackBytes []byte
	var ackHex string
	if serviceType == 0x01 { // Acknowledged request
		ackBytes = BuildCalAmpACK(optsRaw, seq, msgType)
		if modeA && len(ackBytes) > 0 {
			framed := make([]byte, 2+len(ackBytes))
			binary.BigEndian.PutUint16(framed[0:2], uint16(len(ackBytes)))
			copy(framed[2:], ackBytes)
			ackBytes = framed
		}
		ackHex = strings.ToUpper(hex.EncodeToString(ackBytes))
	}

	fr := &Frame{
		Protocol:     ProtoCalAmp,
		DeviceID:     deviceID,
		IMEI:         imei,
		SerialNumber: seq,
		ReportType:   fmt.Sprintf("LMDirect_Type%d", msgType),
		CRCOK:        true,
		AckHex:       ackHex,
		AckBytes:     ackBytes,
	}

	switch msgType {
	case 0: // Null Message (keepalive / heartbeat)
		if pos != len(raw) {
			return nil, fmt.Errorf("calamp null message has %d unexpected trailing bytes", len(raw)-pos)
		}
		fr.IsHeartbeat = true
		return fr, nil

	case 1: // Type 1 = ACK/NAK (0..6B body)
		if len(raw)-pos > 6 {
			return nil, fmt.Errorf("calamp ACK/NAK message invalid body length %d (expected <= 6)", len(raw)-pos)
		}
		fr.IsHandshakeOnly = true
		return fr, nil

	case 3: // Type 3 = ID Report (variable length)
		fr.IsHandshakeOnly = true
		return fr, nil

	case 2, 8: // Type 2 = Event Report, Type 8 = Locate Report
		if pos+26 > len(raw) {
			return nil, fmt.Errorf("calamp event report too short (%d payload bytes)", len(raw)-pos)
		}
		rem := len(raw) - pos
		accOff := 36
		if msgType == 2 {
			accOff = 38
		}
		if rem >= accOff+2 {
			accCount := int(raw[pos+accOff] & 0x3F)
			expected := accOff + 2 + accCount*4
			if rem != expected {
				return nil, fmt.Errorf("calamp type %d body length mismatch: got %d, expected %d", msgType, rem, expected)
			}
		}
		updateTime := binary.BigEndian.Uint32(raw[pos : pos+4])
		// timeOfFix at pos+4..pos+8
		latE7 := int64(int32(binary.BigEndian.Uint32(raw[pos+8 : pos+12])))
		lonE7 := int64(int32(binary.BigEndian.Uint32(raw[pos+12 : pos+16])))
		altCm := int32(binary.BigEndian.Uint32(raw[pos+16 : pos+20]))
		speedCmPerS := binary.BigEndian.Uint32(raw[pos+20 : pos+24])
		heading := binary.BigEndian.Uint16(raw[pos+24 : pos+26])

		var sats uint8
		var fixStatus uint8
		var hdopX10 int64
		var eventCode uint8
		var ios []IOElement
		var events []string

		if pos+27 <= len(raw) {
			sats = raw[pos+26]
		}
		if pos+28 <= len(raw) {
			fixStatus = raw[pos+27]
		}
		if pos+34 <= len(raw) {
			hdopX10 = int64(raw[pos+33])
		}
		if pos+35 <= len(raw) {
			ign := uint64(raw[pos+34] & 0x01)
			ios = append(ios, IOElement{ID: 239, Size: 1, UintVal: ign, IntVal: int64(ign)})
			if ign == 1 {
				events = append(events, "ignition_on")
			} else {
				events = append(events, "ignition_off")
			}
		}
		if msgType == 2 && pos+38 <= len(raw) {
			eventCode = raw[pos+37]
		}

		// Speed conversion: cm/s -> km/h * 10 = (cm_s * 36) / 100
		speedKmhX10 := int64(speedCmPerS) * 36 / 100
		ts := time.Unix(int64(updateTime), 0).UTC()
		rec := Record{
			TimestampMs: ts.UnixMilli(),
			RecordedAt:  ts.Format(time.RFC3339),
			AlarmCode:   eventCode,
			IO:          ios,
			Events:      events,
			GNSS: GNSSElement{
				LatE7:       latE7,
				LonE7:       lonE7,
				AltitudeM:   altCm / 100,
				HeadingDeg:  heading,
				SpeedKmhX10: speedKmhX10,
				Satellites:  sats,
				HDOPX10:     hdopX10,
				FixValid:    (fixStatus&0x08 == 0) && (latE7 != 0 || lonE7 != 0),
			},
		}
		fr.Records = []Record{rec}

	case 10: // Mini Event Report (compressed 19 bytes)
		if len(raw)-pos != 19 {
			return nil, fmt.Errorf("calamp mini event report invalid length (%d payload bytes, expected 19)", len(raw)-pos)
		}
		updateTime := binary.BigEndian.Uint32(raw[pos : pos+4])
		latE7 := int64(int32(binary.BigEndian.Uint32(raw[pos+4 : pos+8])))
		lonE7 := int64(int32(binary.BigEndian.Uint32(raw[pos+8 : pos+12])))
		heading := binary.BigEndian.Uint16(raw[pos+12 : pos+14])
		speedKmh := int64(raw[pos+14])
		fixSats := raw[pos+15]
		sats := fixSats & 0x0F
		fixInvalid := (fixSats & 0x80) != 0
		inputs := raw[pos+17]
		eventCode := raw[pos+18]

		ign := uint64(inputs & 0x01)
		events := []string{"ignition_off"}
		if ign == 1 {
			events[0] = "ignition_on"
		}
		ts := time.Unix(int64(updateTime), 0).UTC()
		fr.Records = []Record{{
			TimestampMs: ts.UnixMilli(),
			RecordedAt:  ts.Format(time.RFC3339),
			AlarmCode:   eventCode,
			IO:          []IOElement{{ID: 239, Size: 1, UintVal: ign, IntVal: int64(ign)}},
			Events:      events,
			GNSS: GNSSElement{
				LatE7:       latE7,
				LonE7:       lonE7,
				HeadingDeg:  heading,
				SpeedKmhX10: speedKmh * 10,
				Satellites:  sats,
				FixValid:    !fixInvalid && (latE7 != 0 || lonE7 != 0),
			},
		}}
	default:
		return nil, fmt.Errorf("unsupported calamp message type %d", msgType)
	}

	return fr, nil
}
