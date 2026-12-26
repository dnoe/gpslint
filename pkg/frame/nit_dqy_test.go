package frame

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildTeltonikaCmdFrame(codecID, typeByte byte, cmdPayloads [][]byte) []byte {
	qty := byte(len(cmdPayloads))
	avl := []byte{codecID, qty}
	for _, p := range cmdPayloads {
		avl = append(avl, typeByte)
		avl = appendUint32(avl, uint32(len(p)))
		avl = append(avl, p...)
	}
	avl = append(avl, qty)
	return wrapTeltonikaTCP(avl)
}

func TestRedactTeltonikaCodec13And14(t *testing.T) {
	secretCmd := []byte("setparam 2001:secret_apn_pass")
	realIMEI := "352093089123458"
	realIMEIBCD, err := EncodeIMEIBCD(realIMEI)
	if err != nil {
		t.Fatal(err)
	}

	// Codec 13 (0x0D): 4-byte timestamp + command text
	c13Payload := append([]byte{0x67, 0x6B, 0x12, 0x34}, secretCmd...)
	raw13 := buildTeltonikaCmdFrame(0x0D, 0x06, [][]byte{c13Payload})
	red13, err := Redact(raw13, ProtoTeltonikaCodec13)
	if err != nil {
		t.Fatalf("Codec 13 Redact failed: %v", err)
	}
	if bytes.Contains(red13, secretCmd) || bytes.Contains(red13, []byte("secret_apn_pass")) {
		t.Fatalf("Codec 13 Redact leaked command payload: %X", red13)
	}
	if bytes.Contains(red13, []byte{0x67, 0x6B, 0x12, 0x34}) {
		t.Fatalf("Codec 13 Redact leaked raw timestamp: %X", red13)
	}
	chk13, err := Check(red13, ProtoTeltonikaCodec13)
	if err != nil || !chk13.OK || !chk13.CRCOK {
		t.Fatalf("Check(Redact(Codec13)) failed: chk=%+v err=%v", chk13, err)
	}
	fr13, err := DecodeTeltonika(red13)
	if err != nil || fr13.Command == nil || fr13.Command.Text != "REDACTED" {
		t.Fatalf("unexpected decoded redacted Codec 13: %+v err=%v", fr13, err)
	}

	// Codec 14 (0x0E): 8-byte embedded IMEI + command text (qty=2)
	c14Payload1 := append(append([]byte(nil), realIMEIBCD...), secretCmd...)
	c14Payload2 := append([]byte(realIMEI[:8]), []byte("getver_secret_2")...)
	raw14 := buildTeltonikaCmdFrame(0x0E, 0x05, [][]byte{c14Payload1, c14Payload2})
	red14, err := Redact(raw14, ProtoTeltonikaCodec14)
	if err != nil {
		t.Fatalf("Codec 14 Redact failed: %v", err)
	}
	for _, leak := range [][]byte{realIMEIBCD, []byte(realIMEI[:8]), secretCmd, []byte("getver_secret_2")} {
		if bytes.Contains(red14, leak) {
			t.Fatalf("Codec 14 Redact leaked %X in %X", leak, red14)
		}
	}
	chk14, err := Check(red14, ProtoTeltonikaCodec14)
	if err != nil || !chk14.OK || !chk14.CRCOK {
		t.Fatalf("Check(Redact(Codec14)) failed: chk=%+v err=%v", chk14, err)
	}
	fr14, err := DecodeTeltonika(red14)
	if err != nil || fr14.Command == nil || fr14.Command.Quantity != 2 {
		t.Fatalf("unexpected decoded redacted Codec 14: %+v err=%v", fr14, err)
	}
	if fr14.Command.Text != "REDACTED\nREDACTED" {
		t.Fatalf("Codec 14 redacted text=%q, want REDACTED\\nREDACTED", fr14.Command.Text)
	}

	// Codec 14 UDP wrapper
	avl14 := raw14[8 : len(raw14)-4]
	udpLen := 2 + 1 + 1 + 2 + 15 + len(avl14)
	udp14 := make([]byte, 2+udpLen)
	binary.BigEndian.PutUint16(udp14[0:2], uint16(udpLen))
	binary.BigEndian.PutUint16(udp14[2:4], 0x1234)
	udp14[4] = 0x01
	udp14[5] = 0x07
	binary.BigEndian.PutUint16(udp14[6:8], 15)
	copy(udp14[8:23], []byte(realIMEI))
	copy(udp14[23:], avl14)

	redUDP14, err := Redact(udp14, ProtoTeltonikaCodec14)
	if err != nil {
		t.Fatalf("Codec 14 UDP Redact failed: %v", err)
	}
	for _, leak := range [][]byte{[]byte(realIMEI), realIMEIBCD, secretCmd} {
		if bytes.Contains(redUDP14, leak) {
			t.Fatalf("Codec 14 UDP Redact leaked %X", leak)
		}
	}
	chkUDP14, err := Check(redUDP14, ProtoTeltonikaCodec14)
	if err != nil || !chkUDP14.OK || !chkUDP14.CRCOK {
		t.Fatalf("Check(Redact(Codec14 UDP)) failed: chk=%+v err=%v", chkUDP14, err)
	}
}

func TestRedactGT06LoginTrailingPassword(t *testing.T) {
	realIMEI := "352093089123458"
	bcd, err := EncodeIMEIBCD(realIMEI)
	if err != nil {
		t.Fatal(err)
	}
	trailingSecret := []byte{0x10, 0x22, 'S', 'E', 'C', 'R', 'E', 'T', 'P', 'W', 'D', '9'}
	content := append(append([]byte(nil), bcd...), trailingSecret...)
	pktLen := 1 + len(content) + 4
	raw := make([]byte, 2+1+pktLen+2)
	raw[0], raw[1], raw[2], raw[3] = 0x78, 0x78, byte(pktLen), 0x01
	copy(raw[4:], content)
	serialPos := 4 + len(content)
	binary.BigEndian.PutUint16(raw[serialPos:serialPos+2], 0x0042)
	crcPos := serialPos + 2
	binary.BigEndian.PutUint16(raw[crcPos:crcPos+2], CRCITU(raw[2:crcPos]))
	raw[crcPos+2], raw[crcPos+3] = 0x0D, 0x0A

	red, err := Redact(raw, ProtoGT06)
	if err != nil {
		t.Fatalf("GT06 0x01 Redact failed: %v", err)
	}
	if bytes.Contains(red, bcd) || bytes.Contains(red, []byte("SECRETPWD9")) {
		t.Fatalf("GT06 0x01 Redact leaked IMEI or password: %X", red)
	}
	redTail := red[4+8 : 4+len(content)]
	if !bytes.Equal(redTail, make([]byte, len(trailingSecret))) {
		t.Fatalf("GT06 0x01 trailing bytes not zeroed: %X", redTail)
	}
	chk, err := Check(red, ProtoGT06)
	if err != nil || !chk.OK || !chk.CRCOK {
		t.Fatalf("Check(Redact(GT06 0x01)) failed: chk=%+v err=%v", chk, err)
	}
	fr, err := DecodeGT06(red)
	if err != nil || fr.IMEI != SyntheticSafeIMEI {
		t.Fatalf("DecodeGT06(Redact(0x01)) got IMEI=%q err=%v", fr.IMEI, err)
	}
}

func FuzzRedactCodec1314AndGT06Login(f *testing.F) {
	f.Add(uint8(0), "352093089123458", "CANARY_SECRET_CMD_1234")
	f.Add(uint8(1), "352093089123458", "CANARY_SECRET_CMD_5678")
	f.Add(uint8(2), "352093089123458", "CANARY_PASSWORD_9999")
	f.Fuzz(func(t *testing.T, kind uint8, imeiRaw string, secret string) {
		if len(secret) < 6 {
			secret = secret + "CANARY"
		}
		if len(secret) > 64 {
			secret = secret[:64]
		}
		// Skip inputs equal to the redaction sentinel or all-zero bytes.
		isAllZero := true
		for i := 0; i < len(secret); i++ {
			if secret[i] != 0 {
				isAllZero = false
				break
			}
		}
		if isAllZero || secret == "REDACTED" {
			t.Skip()
		}
		realIMEI := "352093089123458"
		if len(imeiRaw) == 15 {
			allDigits := true
			for i := 0; i < 15; i++ {
				if imeiRaw[i] < '0' || imeiRaw[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				realIMEI = imeiRaw
			}
		}
		if _, err := EncodeIMEIBCD(realIMEI); err != nil {
			t.Skip()
		}
		bcd, _ := EncodeIMEIBCD(realIMEI)
		switch kind % 3 {
		case 0: // Teltonika Codec 13 (0x0D)
			payload := append([]byte{0x67, 0x6B, 0xAA, 0xBB}, []byte(secret)...)
			raw := buildTeltonikaCmdFrame(0x0D, 0x06, [][]byte{payload})
			red, rerr := Redact(raw, ProtoTeltonikaCodec13)
			if rerr != nil {
				t.Fatalf("Codec 13 Redact: %v", rerr)
			}
			fr13, ferr := DecodeTeltonika(red)
			if ferr != nil || fr13.Command == nil || fr13.Command.Text != "REDACTED" {
				t.Fatalf("Codec 13 Redact did not replace command text: %+v err=%v", fr13, ferr)
			}
			if chk, cerr := Check(red, ProtoTeltonikaCodec13); cerr != nil || !chk.OK || !chk.CRCOK {
				t.Fatalf("Codec 13 Check(Redact) failed: %+v err=%v", chk, cerr)
			}
		case 1: // Teltonika Codec 14 (0x0E)
			payload := append(append([]byte(nil), bcd...), []byte(secret)...)
			raw := buildTeltonikaCmdFrame(0x0E, 0x05, [][]byte{payload})
			red, rerr := Redact(raw, ProtoTeltonikaCodec14)
			if rerr != nil {
				t.Fatalf("Codec 14 Redact: %v", rerr)
			}
			fr14, ferr := DecodeTeltonika(red)
			if ferr != nil || fr14.Command == nil || fr14.Command.Text != "REDACTED" {
				t.Fatalf("Codec 14 Redact did not replace command text: %+v err=%v", fr14, ferr)
			}
			redIMEI := red[8+2+5 : 8+2+5+8]
			if !bytes.Equal(redIMEI, mustEncodeSafeIMEIBCD()) {
				t.Fatalf("Codec 14 embedded IMEI not replaced with safe BCD: %X", redIMEI)
			}
			if chk, cerr := Check(red, ProtoTeltonikaCodec14); cerr != nil || !chk.OK || !chk.CRCOK {
				t.Fatalf("Codec 14 Check(Redact) failed: %+v err=%v", chk, cerr)
			}
		case 2: // GT06 0x01 Login with trailing password bytes
			content := append(append([]byte(nil), bcd...), []byte(secret)...)
			pktLen := 1 + len(content) + 4
			if pktLen > 255 {
				t.Skip()
			}
			raw := make([]byte, 2+1+pktLen+2)
			raw[0], raw[1], raw[2], raw[3] = 0x78, 0x78, byte(pktLen), 0x01
			copy(raw[4:], content)
			sp := 4 + len(content)
			binary.BigEndian.PutUint16(raw[sp:sp+2], 0x0011)
			cp := sp + 2
			binary.BigEndian.PutUint16(raw[cp:cp+2], CRCITU(raw[2:cp]))
			raw[cp+2], raw[cp+3] = 0x0D, 0x0A
			red, rerr := Redact(raw, ProtoGT06)
			if rerr != nil {
				t.Fatalf("GT06 0x01 Redact: %v", rerr)
			}
			redIMEI := red[4:12]
			if !bytes.Equal(redIMEI, mustEncodeSafeIMEIBCD()) {
				t.Fatalf("GT06 0x01 IMEI not replaced with safe BCD: %X", redIMEI)
			}
			redTail := red[12 : 12+len(secret)]
			if !bytes.Equal(redTail, make([]byte, len(secret))) {
				t.Fatalf("GT06 0x01 trailing password bytes not zeroed: %X", redTail)
			}
			if chk, cerr := Check(red, ProtoGT06); cerr != nil || !chk.OK || !chk.CRCOK {
				t.Fatalf("GT06 0x01 Check(Redact) failed: %+v err=%v", chk, cerr)
			}
		}
	})
}

func mustEncodeSafeIMEIBCD() []byte {
	b, _ := EncodeIMEIBCD(SyntheticSafeIMEI)
	return b
}
