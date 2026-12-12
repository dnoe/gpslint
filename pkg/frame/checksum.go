package frame

import (
	"encoding/hex"
	"fmt"
	"strings"
)

var (
	crc16IBMTable = func() [256]uint16 {
		var t [256]uint16
		for i := 0; i < 256; i++ {
			c := uint16(i)
			for j := 0; j < 8; j++ {
				if c&1 != 0 {
					c = (c >> 1) ^ 0xA001
				} else {
					c >>= 1
				}
			}
			t[i] = c
		}
		return t
	}()

	crcITUTable = func() [256]uint16 {
		var t [256]uint16
		for i := 0; i < 256; i++ {
			c := uint16(i)
			for j := 0; j < 8; j++ {
				if c&1 != 0 {
					c = (c >> 1) ^ 0x8408
				} else {
					c >>= 1
				}
			}
			t[i] = c
		}
		return t
	}()

	imeiReplacer = strings.NewReplacer("-", "", " ", "")
)

// CRC16IBM computes the Teltonika reflected CRC-16/IBM checksum
// (polynomial 0xA001, initial value 0x0000, xorout 0x0000).
func CRC16IBM(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc = (crc >> 8) ^ crc16IBMTable[byte(crc)^b]
	}
	return crc
}

// CRCITU computes the Concox GT06 reflected CRC-ITU / X.25 checksum
// (polynomial 0x8408, initial value 0xFFFF, xorout 0xFFFF).
func CRCITU(data []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, b := range data {
		crc = (crc >> 8) ^ crcITUTable[byte(crc)^b]
	}
	return crc ^ 0xFFFF
}

// ComputeIMEICheckDigit computes the Luhn Modulo-10 check digit for a 14-digit TAC+SNR prefix.
func ComputeIMEICheckDigit(prefix14 string) (byte, error) {
	s := strings.TrimSpace(prefix14)
	if len(s) != 14 {
		return 0, fmt.Errorf("IMEI prefix must be 14 digits, got %d", len(s))
	}
	sum := 0
	for i := 0; i < 14; i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid IMEI digit at position %d", i)
		}
		d := int(s[i] - '0')
		if i%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	cd := (10 - (sum % 10)) % 10
	return byte('0' + cd), nil
}

// ValidateIMEI validates a 15-digit IMEI using Luhn Modulo-10 and returns structural metadata.
func ValidateIMEI(imei string) (IMEIInfo, error) {
	clean := imei
	fast := len(clean) == 15
	if fast {
		for i := 0; i < 15; i++ {
			if clean[i] < '0' || clean[i] > '9' {
				fast = false
				break
			}
		}
	}
	if !fast {
		clean = imeiReplacer.Replace(strings.TrimSpace(imei))
		if len(clean) != 15 {
			return IMEIInfo{}, fmt.Errorf("IMEI must be 15 digits, got %d", len(clean))
		}
		for i := 0; i < 15; i++ {
			if clean[i] < '0' || clean[i] > '9' {
				return IMEIInfo{}, fmt.Errorf("IMEI contains non-digit character %q", clean[i])
			}
		}
	}
	exp, err := ComputeIMEICheckDigit(clean[:14])
	if err != nil {
		return IMEIInfo{}, err
	}
	bcd, err := EncodeIMEIBCD(clean)
	if err != nil {
		return IMEIInfo{}, err
	}
	return IMEIInfo{
		IMEI:          clean,
		TAC:           clean[:8],
		SNR:           clean[8:14],
		CheckDigit:    clean[14:15],
		ExpectedDigit: string(exp),
		Valid:         clean[14] == exp,
		BCDEncodedHex: strings.ToUpper(hex.EncodeToString(bcd)),
	}, nil
}

// EncodeIMEIBCD encodes a 15-digit IMEI into Concox GT06 8-byte left-zero-padded BCD.
func EncodeIMEIBCD(imei string) ([]byte, error) {
	if len(imei) != 15 {
		return nil, fmt.Errorf("IMEI must be 15 digits")
	}
	padded := "0" + imei
	out := make([]byte, 8)
	for i := 0; i < 8; i++ {
		hi := padded[2*i] - '0'
		lo := padded[2*i+1] - '0'
		if hi > 9 || lo > 9 {
			return nil, fmt.Errorf("invalid digit in IMEI")
		}
		out[i] = (hi << 4) | lo
	}
	return out, nil
}

// EncodeIMEIBCDTrailingF encodes a 15-digit IMEI into CalAmp 8-byte trailing-0xF packed BCD.
func EncodeIMEIBCDTrailingF(imei string) ([]byte, error) {
	if len(imei) != 15 {
		return nil, fmt.Errorf("IMEI must be 15 digits")
	}
	for i := 0; i < 15; i++ {
		if imei[i] < '0' || imei[i] > '9' {
			return nil, fmt.Errorf("invalid digit in IMEI")
		}
	}
	out := make([]byte, 8)
	for i := 0; i < 7; i++ {
		hi := imei[2*i] - '0'
		lo := imei[2*i+1] - '0'
		out[i] = (hi << 4) | lo
	}
	out[7] = ((imei[14] - '0') << 4) | 0x0F
	return out, nil
}

// DecodeIMEIBCD decodes an 8-byte GT06 (leading 0x0) or CalAmp (trailing 0xF) BCD IMEI.
func DecodeIMEIBCD(b []byte) (string, error) {
	if len(b) != 8 {
		return "", fmt.Errorf("BCD IMEI must be 8 bytes, got %d", len(b))
	}
	var digits [16]byte
	if b[7]&0x0F == 0x0F {
		for i := 0; i < 7; i++ {
			hi := (b[i] >> 4) & 0x0F
			lo := b[i] & 0x0F
			if hi > 9 || lo > 9 {
				return "", fmt.Errorf("non-BCD nibble at byte %d: 0x%02X", i, b[i])
			}
			digits[2*i] = '0' + hi
			digits[2*i+1] = '0' + lo
		}
		hi7 := (b[7] >> 4) & 0x0F
		if hi7 > 9 {
			return "", fmt.Errorf("non-BCD nibble at byte 7: 0x%02X", b[7])
		}
		digits[14] = '0' + hi7
		return string(digits[:15]), nil
	}
	for i := 0; i < 8; i++ {
		hi := (b[i] >> 4) & 0x0F
		lo := b[i] & 0x0F
		if hi > 9 || lo > 9 {
			return "", fmt.Errorf("non-BCD nibble at byte %d: 0x%02X", i, b[i])
		}
		digits[2*i] = '0' + hi
		digits[2*i+1] = '0' + lo
	}
	if digits[0] != '0' {
		return "", fmt.Errorf("BCD IMEI missing leading zero pad nibble: got 0x%X", b[0]>>4)
	}
	return string(digits[1:16]), nil
}
