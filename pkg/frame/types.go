package frame

import (
	"fmt"
	"strconv"
	"strings"
)

// Protocol identifies a supported hardware GPS tracker framing format.
type Protocol string

const (
	ProtoUnknown          Protocol = "unknown"
	ProtoTeltonikaCodec8  Protocol = "teltonika_codec8"
	ProtoTeltonikaCodec8E Protocol = "teltonika_codec8e"
	ProtoTeltonikaCodec16 Protocol = "teltonika_codec16"
	ProtoTeltonikaCodec12 Protocol = "teltonika_codec12"
	ProtoTeltonikaCodec13 Protocol = "teltonika_codec13"
	ProtoTeltonikaCodec14 Protocol = "teltonika_codec14"
	ProtoQueclink         Protocol = "queclink_atrack"
	ProtoGT06             Protocol = "concox_gt06"
	ProtoCalAmp           Protocol = "calamp_lmdirect"
)

// Frame is the normalized output of decoding one binary or ASCII tracker packet.
type Frame struct {
	Protocol        Protocol      `json:"protocol"`
	IMEI            string        `json:"imei,omitempty"`
	DeviceID        string        `json:"device_id,omitempty"`
	CodecID         uint8         `json:"codec_id,omitempty"`
	GT06Proto       uint8         `json:"gt06_proto,omitempty"`
	ReportType      string        `json:"report_type,omitempty"`
	SerialNumber    uint16        `json:"serial_number,omitempty"`
	UDPPacketID     uint16        `json:"udp_packet_id,omitempty"`
	UDPAVLPktID     uint8         `json:"udp_avl_packet_id,omitempty"`
	CRCOK           bool          `json:"crc_ok"`
	ExpectedCRC     uint32        `json:"expected_crc,omitempty"`
	ActualCRC       uint32        `json:"actual_crc,omitempty"`
	AckHex          string        `json:"ack_hex,omitempty"`
	AckASCII        string        `json:"ack_ascii,omitempty"`
	AckBytes        []byte        `json:"-"`
	IsHandshakeOnly bool          `json:"is_handshake_only,omitempty"`
	IsHeartbeat     bool          `json:"is_heartbeat,omitempty"`
	Command         *CommandFrame `json:"command,omitempty"`
	Records         []Record      `json:"records,omitempty"`
}

// CommandFrame captures a Teltonika Codec 12 GPRS command or response.
type CommandFrame struct {
	Direction string `json:"direction"` // "request" or "response"
	TypeByte  uint8  `json:"type_byte"`
	Quantity  uint8  `json:"quantity"`
	Text      string `json:"text"`
}

// Record represents a single decoded GNSS/telemetry record inside a Frame.
type Record struct {
	TimestampMs  int64       `json:"timestamp_ms"`
	RecordedAt   string      `json:"recorded_at"`
	Priority     uint8       `json:"priority"`
	GNSS         GNSSElement `json:"gnss"`
	EventIOID    uint16      `json:"event_io_id,omitempty"`
	GenerationID uint8       `json:"generation_id,omitempty"`
	IO           []IOElement `json:"io,omitempty"`
	AlarmCode    uint8       `json:"alarm_code,omitempty"`
	Events       []string    `json:"events,omitempty"`
}

// GNSSElement holds integer fixed-point GNSS coordinates and kinematics (zero floats).
type GNSSElement struct {
	LatE7       int64  `json:"lat_e7"`
	LonE7       int64  `json:"lon_e7"`
	AltitudeM   int32  `json:"altitude_m"`
	HeadingDeg  uint16 `json:"heading_deg"`
	SpeedKmhX10 int64  `json:"speed_kmh_x10"`
	Satellites  uint8  `json:"satellites"`
	HDOPX10     int64  `json:"hdop_x10,omitempty"`
	FixValid    bool   `json:"fix_valid"`
}

// IOElement holds one decoded vendor AVL or sensor telemetry attribute.
type IOElement struct {
	ID          uint16 `json:"id"`
	Size        int    `json:"size"`
	Signed      bool   `json:"signed,omitempty"`
	VariableLen bool   `json:"variable_len,omitempty"`
	IntVal      int64  `json:"int_val,omitempty"`
	UintVal     uint64 `json:"uint_val,omitempty"`
	BytesHex    string `json:"bytes_hex,omitempty"`
	RawStr      string `json:"raw_str,omitempty"`
}

// IMEIInfo summarizes 15-digit IMEI structure and Luhn check digit validity.
type IMEIInfo struct {
	IMEI          string `json:"imei"`
	TAC           string `json:"tac"`
	SNR           string `json:"snr"`
	CheckDigit    string `json:"check_digit"`
	ExpectedDigit string `json:"expected_digit"`
	Valid         bool   `json:"valid"`
	BCDEncodedHex string `json:"bcd_encoded_hex"`
}

// Diagnostic describes a framing, checksum, or field warning/error.
type Diagnostic struct {
	Severity string `json:"severity"` // "error" or "warn"
	Code     string `json:"code"`
	Offset   int    `json:"offset,omitempty"`
	Message  string `json:"message"`
}

// CheckReport is the structured result of validating a raw packet capture.
type CheckReport struct {
	OK          bool         `json:"ok"`
	Protocol    Protocol     `json:"protocol"`
	ByteLen     int          `json:"byte_len"`
	RecordCount int          `json:"record_count"`
	CRCOK       bool         `json:"crc_ok"`
	IMEI        *IMEIInfo    `json:"imei,omitempty"`
	AckHex      string       `json:"ack_hex,omitempty"`
	AckASCII    string       `json:"ack_ascii,omitempty"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
}

// FormatE7 converts 1e-7 fixed-point degrees (e.g. -1234 -> "-0.0001234") without floats.
func FormatE7(e7 int64) string {
	return FormatScaled(e7, 7)
}

const maxFormatScaledDecimals = 128

// FormatScaled converts a fixed-point integer scaled by 10^decimals into a decimal string without floats.
func FormatScaled(val int64, decimals int) string {
	if decimals <= 0 {
		return strconv.FormatInt(val, 10)
	}
	if decimals > maxFormatScaledDecimals {
		decimals = maxFormatScaledDecimals
	}
	sign := ""
	u := uint64(val)
	if val < 0 {
		sign = "-"
		u = uint64(-val)
	}
	digits := strconv.FormatUint(u, 10)
	if len(digits) <= decimals {
		return sign + "0." + strings.Repeat("0", decimals-len(digits)) + digits
	}
	split := len(digits) - decimals
	return sign + digits[:split] + "." + digits[split:]
}

// ParseDecimalScaled parses a base-10 string like "-122.0840000" into integer units * 10^decimals.
// Exact integer parsing without IEEE-754 floating-point math.
func ParseDecimalScaled(s string, decimals int) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty decimal value")
	}
	if decimals < 0 || decimals > 12 {
		return 0, fmt.Errorf("unsupported scale %d", decimals)
	}
	neg := false
	switch s[0] {
	case '-':
		neg = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if s == "" {
		return 0, fmt.Errorf("empty decimal digits")
	}

	wholeStr, fracStr, hasDot := strings.Cut(s, ".")
	if hasDot && strings.ContainsRune(fracStr, '.') {
		return 0, fmt.Errorf("multiple decimal points")
	}
	if wholeStr == "" && fracStr == "" {
		return 0, fmt.Errorf("missing digits")
	}
	for i := 0; i < len(wholeStr); i++ {
		if wholeStr[i] < '0' || wholeStr[i] > '9' {
			return 0, fmt.Errorf("invalid digit %q", wholeStr[i])
		}
	}
	for i := 0; i < len(fracStr); i++ {
		if fracStr[i] < '0' || fracStr[i] > '9' {
			return 0, fmt.Errorf("invalid fractional digit %q", fracStr[i])
		}
	}

	var whole uint64
	if wholeStr != "" {
		w, err := strconv.ParseUint(wholeStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("integer overflow: %w", err)
		}
		whole = w
	}

	// Pad or truncate fractional digits (round half up on the (decimals+1)th digit).
	roundUp := false
	if len(fracStr) > decimals {
		if fracStr[decimals] >= '5' {
			roundUp = true
		}
		fracStr = fracStr[:decimals]
	}
	for len(fracStr) < decimals {
		fracStr += "0"
	}

	var frac uint64
	if fracStr != "" {
		f, err := strconv.ParseUint(fracStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("fraction overflow: %w", err)
		}
		frac = f
	}
	scale := uint64(1)
	for i := 0; i < decimals; i++ {
		scale *= 10
	}
	if whole > (uint64(1<<62) / scale) {
		return 0, fmt.Errorf("scaled value overflow")
	}
	total := whole*scale + frac
	if roundUp {
		total++
	}
	if total > uint64(1<<63-1) {
		return 0, fmt.Errorf("int64 overflow")
	}
	if neg {
		return -int64(total), nil
	}
	return int64(total), nil
}
