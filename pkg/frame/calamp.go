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

// DecodeCalAmp parses CalAmp LMDirect UDP/TCP packets (options header + 4B message header + Event/ID report).
func DecodeCalAmp(raw []byte) (*Frame, error) {
	if len(raw) < 7 {
		return nil, fmt.Errorf("calamp packet too short (%d bytes)", len(raw))
	}
	if raw[0]&0x80 == 0 {
		return nil, fmt.Errorf("calamp options bit 7 (0x80) not set")
	}

	opts := raw[0]
	pos := 1
	var deviceID string

	if opts&0x01 != 0 { // Mobile ID present
		if pos >= len(raw) {
			return nil, fmt.Errorf("truncated mobile_id length")
		}
		idLen := int(raw[pos])
		pos++
		if pos+idLen > len(raw) {
			return nil, fmt.Errorf("truncated mobile_id bytes")
		}
		deviceID = strings.ToUpper(hex.EncodeToString(raw[pos : pos+idLen]))
		if len(deviceID) == 15 || (len(deviceID) == 16 && strings.HasPrefix(deviceID, "0")) {
			trimmed := strings.TrimLeft(deviceID, "0")
			if len(trimmed) == 15 {
				deviceID = trimmed
			}
		}
		pos += idLen
	}
	if opts&0x02 != 0 { // Mobile ID Type present
		if pos >= len(raw) {
			return nil, fmt.Errorf("truncated mobile_id_type length")
		}
		tLen := int(raw[pos])
		pos += 1 + tLen
		if pos > len(raw) {
			return nil, fmt.Errorf("truncated mobile_id_type bytes")
		}
	}
	for _, flag := range []byte{0x04, 0x08, 0x10, 0x20} {
		if opts&flag != 0 {
			if pos >= len(raw) {
				return nil, fmt.Errorf("truncated option 0x%02X", flag)
			}
			fLen := int(raw[pos])
			pos += 1 + fLen
			if pos > len(raw) {
				return nil, fmt.Errorf("truncated option 0x%02X bytes", flag)
			}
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

	var ackHex string
	if serviceType == 0x01 { // Acknowledged request
		ackHex = strings.ToUpper(hex.EncodeToString(BuildCalAmpACK(optsRaw, seq, msgType)))
	}

	fr := &Frame{
		Protocol:     ProtoCalAmp,
		DeviceID:     deviceID,
		SerialNumber: seq,
		ReportType:   fmt.Sprintf("LMDirect_Type%d", msgType),
		CRCOK:        true,
		AckHex:       ackHex,
	}
	if len(deviceID) == 15 {
		fr.IMEI = deviceID
	}

	if msgType == 1 { // ID Report
		fr.IsHandshakeOnly = true
		return fr, nil
	}

	if msgType == 2 { // Event Report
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
		var eventCode uint8
		if pos+27 <= len(raw) {
			sats = raw[pos+26]
		}
		if pos+28 <= len(raw) {
			fixStatus = raw[pos+27]
		}
		if pos+33 <= len(raw) {
			eventCode = raw[pos+32]
		}

		// Speed conversion: cm/s -> km/h * 10 = (cm_s * 36) / 100
		speedKmhX10 := int64(speedCmPerS) * 36 / 100
		ts := time.Unix(int64(updateTime), 0).UTC()
		rec := Record{
			TimestampMs: ts.UnixMilli(),
			RecordedAt:  ts.Format(time.RFC3339),
			AlarmCode:   eventCode,
			GNSS: GNSSElement{
				LatE7:       latE7,
				LonE7:       lonE7,
				AltitudeM:   altCm / 100,
				HeadingDeg:  heading,
				SpeedKmhX10: speedKmhX10,
				Satellites:  sats,
				FixValid:    (fixStatus&0x01 == 0) && (latE7 != 0 || lonE7 != 0),
			},
		}
		fr.Records = []Record{rec}
	}

	return fr, nil
}
