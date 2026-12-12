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

func parseCalAmpOptions(raw []byte) (pos int, mobileIDBytes []byte, mobileIDType uint8, hasType bool, idOffset int, idLen int, err error) {
	if len(raw) < 7 {
		return 0, nil, 0, false, 0, 0, fmt.Errorf("calamp packet too short (%d bytes)", len(raw))
	}
	if raw[0]&0x80 == 0 {
		return 0, nil, 0, false, 0, 0, fmt.Errorf("calamp options bit 7 (0x80) not set")
	}
	opts := raw[0]
	pos = 1

	// Bit 6 (0x40) chains additional option extension bitmask bytes before option payloads.
	extMask := opts
	for extMask&0x40 != 0 {
		if pos >= len(raw) {
			return 0, nil, 0, false, 0, 0, fmt.Errorf("truncated option extension byte")
		}
		extMask = raw[pos]
		pos++
	}

	if opts&0x01 != 0 { // Mobile ID present
		if pos >= len(raw) {
			return 0, nil, 0, false, 0, 0, fmt.Errorf("truncated mobile_id length")
		}
		idLen = int(raw[pos])
		pos++
		if pos+idLen > len(raw) {
			return 0, nil, 0, false, 0, 0, fmt.Errorf("truncated mobile_id bytes")
		}
		idOffset = pos
		mobileIDBytes = raw[pos : pos+idLen]
		pos += idLen
	}
	if opts&0x02 != 0 { // Mobile ID Type present
		if pos >= len(raw) {
			return 0, nil, 0, false, 0, 0, fmt.Errorf("truncated mobile_id_type length")
		}
		tLen := int(raw[pos])
		pos++
		if pos+tLen > len(raw) {
			return 0, nil, 0, false, 0, 0, fmt.Errorf("truncated mobile_id_type bytes")
		}
		if tLen == 1 {
			mobileIDType = raw[pos]
			hasType = true
		}
		pos += tLen
	}
	for _, flag := range []byte{0x04, 0x08, 0x10, 0x20} {
		if opts&flag != 0 {
			if pos >= len(raw) {
				return 0, nil, 0, false, 0, 0, fmt.Errorf("truncated option 0x%02X", flag)
			}
			fLen := int(raw[pos])
			pos += 1 + fLen
			if pos > len(raw) {
				return 0, nil, 0, false, 0, 0, fmt.Errorf("truncated option 0x%02X bytes", flag)
			}
		}
	}
	return pos, mobileIDBytes, mobileIDType, hasType, idOffset, idLen, nil
}

// DecodeCalAmp parses CalAmp LMDirect UDP/TCP packets (options header + 4B message header + Event/ID/Mini Event report).
func DecodeCalAmp(raw []byte) (*Frame, error) {
	pos, mobileIDBytes, mobileIDType, hasType, _, _, err := parseCalAmpOptions(raw)
	if err != nil {
		return nil, err
	}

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
				imei = dec
			} else {
				deviceID = strings.ToUpper(hex.EncodeToString(mobileIDBytes))
			}
		default:
			deviceID = strings.ToUpper(hex.EncodeToString(mobileIDBytes))
		}
		if imei == "" && len(deviceID) == 15 && allDigits(deviceID) {
			imei = deviceID
		}
	}

	optsRaw := raw[:pos]
	if pos+4 > len(raw) {
		return nil, fmt.Errorf("calamp missing 4-byte message header")
	}
	serviceType := raw[pos]
	msgType := raw[pos+1]
	seq := binary.BigEndian.Uint16(raw[pos+2 : pos+4])
	pos += 4

	var ackBytes []byte
	var ackHex string
	if serviceType == 0x01 { // Acknowledged request
		ackBytes = BuildCalAmpACK(optsRaw, seq, msgType)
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
	case 1: // ID Report
		fr.IsHandshakeOnly = true
		return fr, nil

	case 2: // Event Report
		if pos+26 > len(raw) {
			return nil, fmt.Errorf("calamp event report too short (%d payload bytes)", len(raw)-pos)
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
		if pos+38 <= len(raw) {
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

	case 10: // Mini Event Report (compressed 19+ bytes)
		if pos+19 > len(raw) {
			return nil, fmt.Errorf("calamp mini event report too short (%d payload bytes)", len(raw)-pos)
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
	}

	return fr, nil
}
