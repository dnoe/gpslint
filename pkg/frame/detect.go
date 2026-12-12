package frame

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// NormalizeInput converts raw bytes (hex text, base64, ASCII Queclink, or raw binary) into wire bytes.
func NormalizeInput(raw []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false
	}
	if bytes.HasPrefix(trimmed, []byte("+RESP:")) ||
		bytes.HasPrefix(trimmed, []byte("+BUFF:")) ||
		bytes.HasPrefix(trimmed, []byte("+ACK:")) {
		return trimmed, false
	}
	if looksLikeHexString(trimmed) {
		var clean strings.Builder
		clean.Grow(len(trimmed))
		for _, b := range trimmed {
			if b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == ':' || b == '-' {
				continue
			}
			clean.WriteByte(b)
		}
		s := clean.String()
		if len(s) >= 2 && len(s)%2 == 0 {
			if decoded, err := hex.DecodeString(s); err == nil {
				return decoded, true
			}
		}
	}
	// If it looks like plain base64 (not raw binary starting with 0x00, 0x78, 0x79, or 0x80..), try base64 decode.
	if trimmed[0] != 0x00 && trimmed[0] != 0x78 && trimmed[0] != 0x79 && (trimmed[0]&0x80 == 0) {
		if b64, err := base64.StdEncoding.DecodeString(string(trimmed)); err == nil && len(b64) >= 7 {
			return b64, false
		}
	}
	return raw, false
}

func looksLikeHexString(b []byte) bool {
	hexDigits := 0
	for _, c := range b {
		switch {
		case (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
			hexDigits++
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ':' || c == '-':
		default:
			return false
		}
	}
	return hexDigits >= 4
}

func isTeltonikaUDPLike(wire []byte) bool {
	if len(wire) < 26 {
		return false
	}
	pktLen := int(binary.BigEndian.Uint16(wire[0:2]))
	if pktLen < 24 || 2+pktLen != len(wire) {
		return false
	}
	if wire[4] != 0x01 || wire[6] != 0x00 || wire[7] != 0x0F {
		return false
	}
	for i := 8; i < 23; i++ {
		if wire[i] < '0' || wire[i] > '9' {
			return false
		}
	}
	return teltonikaProtoName(wire[23]) != ProtoUnknown
}

// DetectProtocol identifies the tracker protocol from raw wire bytes.
func DetectProtocol(wire []byte) Protocol {
	trimmed := bytes.TrimSpace(wire)
	if bytes.HasPrefix(trimmed, []byte("+RESP:GT")) ||
		bytes.HasPrefix(trimmed, []byte("+BUFF:GT")) ||
		bytes.HasPrefix(trimmed, []byte("+ACK:GT")) {
		return ProtoQueclink
	}
	if len(wire) >= 2 && ((wire[0] == 0x78 && wire[1] == 0x78) || (wire[0] == 0x79 && wire[1] == 0x79)) {
		return ProtoGT06
	}
	if len(wire) >= 9 && wire[0] == 0x00 && wire[1] == 0x00 && wire[2] == 0x00 && wire[3] == 0x00 {
		return teltonikaProtoName(wire[8])
	}
	if len(wire) == 17 && wire[0] == 0x00 && wire[1] == 0x0F {
		return ProtoTeltonikaCodec8E
	}
	if isTeltonikaUDPLike(wire) {
		return teltonikaProtoName(wire[23])
	}
	if len(wire) >= 7 && (wire[0]&0x80) != 0 {
		return ProtoCalAmp
	}
	return ProtoUnknown
}

func decodeWire(wire []byte, hint Protocol) (*Frame, error) {
	if len(wire) == 0 {
		return nil, fmt.Errorf("empty packet input")
	}

	proto := hint
	if proto == "" || proto == ProtoUnknown || proto == "auto" {
		proto = DetectProtocol(wire)
	}

	switch proto {
	case ProtoQueclink, "queclink":
		return DecodeQueclink(wire)
	case ProtoGT06, "gt06":
		return DecodeGT06(wire)
	case ProtoCalAmp, "calamp":
		return DecodeCalAmp(wire)
	case ProtoTeltonikaCodec8, ProtoTeltonikaCodec8E, ProtoTeltonikaCodec16, ProtoTeltonikaCodec12, "teltonika":
		if len(wire) == 17 && wire[0] == 0x00 && wire[1] == 0x0F {
			imei, valid, err := ParseTeltonikaHandshake(wire)
			if err != nil {
				return nil, err
			}
			ack := BuildTeltonikaHandshakeACK(valid)
			return &Frame{
				Protocol:        ProtoTeltonikaCodec8E,
				IMEI:            imei,
				CRCOK:           valid,
				AckBytes:        ack,
				AckHex:          strings.ToUpper(hex.EncodeToString(ack)),
				IsHandshakeOnly: true,
			}, nil
		}
		if isTeltonikaUDPLike(wire) {
			return DecodeTeltonikaUDP(wire)
		}
		return DecodeTeltonika(wire)
	default:
		return nil, fmt.Errorf("could not auto-detect tracker protocol")
	}
}

// DecodeWire decodes raw wire bytes directly using an optional protocol hint without text normalization.
func DecodeWire(wire []byte, hint Protocol) (*Frame, error) {
	return decodeWire(wire, hint)
}

// DecodeInput decodes wire bytes, hex text, base64, or ASCII frames using an optional protocol hint.
func DecodeInput(raw []byte, hint Protocol) (*Frame, error) {
	wire, _ := NormalizeInput(raw)
	return decodeWire(wire, hint)
}

// Check validates framing, checksums, record counts, and IMEIs without returning an error for invalid checksums.
func Check(raw []byte, hint Protocol) (*CheckReport, error) {
	wire, _ := NormalizeInput(raw)
	if len(wire) == 0 {
		return nil, fmt.Errorf("empty packet input")
	}
	fr, err := decodeWire(wire, hint)
	if err != nil {
		return &CheckReport{
			OK:       false,
			Protocol: DetectProtocol(wire),
			ByteLen:  len(wire),
			CRCOK:    false,
			Diagnostics: []Diagnostic{{
				Severity: "error",
				Code:     "ERR_FRAME_DECODE",
				Message:  err.Error(),
			}},
		}, nil
	}

	rep := &CheckReport{
		OK:          fr.CRCOK,
		Protocol:    fr.Protocol,
		ByteLen:     len(wire),
		RecordCount: len(fr.Records),
		CRCOK:       fr.CRCOK,
		AckHex:      fr.AckHex,
		AckASCII:    fr.AckASCII,
	}

	if !fr.CRCOK {
		rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
			Severity: "error",
			Code:     "ERR_CRC_MISMATCH",
			Message:  fmt.Sprintf("checksum mismatch: expected 0x%04X, got 0x%04X", fr.ExpectedCRC, fr.ActualCRC),
		})
	}

	if fr.IMEI != "" {
		info, err := ValidateIMEI(fr.IMEI)
		if err != nil {
			rep.OK = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "error",
				Code:     "ERR_IMEI_FORMAT",
				Message:  err.Error(),
			})
		} else {
			rep.IMEI = &info
			if !info.Valid {
				rep.OK = false
				rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
					Severity: "error",
					Code:     "ERR_IMEI_LUHN",
					Message:  fmt.Sprintf("IMEI %s Luhn check digit failed (got %s, expected %s)", info.IMEI, info.CheckDigit, info.ExpectedDigit),
				})
			}
		}
	}

	for i, r := range fr.Records {
		if r.GNSS.LatE7 < -900_000_000 || r.GNSS.LatE7 > 900_000_000 {
			rep.OK = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "error",
				Code:     "ERR_LAT_RANGE",
				Message:  fmt.Sprintf("record[%d] latitude out of [-90, 90]: %s", i, FormatE7(r.GNSS.LatE7)),
			})
		}
		if r.GNSS.LonE7 < -1_800_000_000 || r.GNSS.LonE7 > 1_800_000_000 {
			rep.OK = false
			rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
				Severity: "error",
				Code:     "ERR_LON_RANGE",
				Message:  fmt.Sprintf("record[%d] longitude out of [-180, 180]: %s", i, FormatE7(r.GNSS.LonE7)),
			})
		}
	}

	return rep, nil
}
