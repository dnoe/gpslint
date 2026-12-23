package dict

import (
	"strconv"
	"strings"

	"github.com/dnoe/gpslint/pkg/frame"
)

// Entry is a generic human-readable protocol code explanation returned by Explain.
type Entry struct {
	Category    string `json:"category"`
	Code        string `json:"code"`
	Name        string `json:"name"`
	Unit        string `json:"unit,omitempty"`
	Description string `json:"description"`
}

var queclinkReports = []Entry{
	{Category: "Queclink @Track", Code: "GTFRI", Name: "Fixed Report Information", Description: "Periodic scheduled GNSS location, speed, heading, odometer, external power, and battery % report."},
	{Category: "Queclink @Track", Code: "GTIGN", Name: "Ignition On", Description: "Triggered when vehicle ignition transitions from OFF to ON."},
	{Category: "Queclink @Track", Code: "GTIGF", Name: "Ignition Off", Description: "Triggered when vehicle ignition transitions from ON to OFF, reporting trip duration and mileage."},
	{Category: "Queclink @Track", Code: "GTTOW", Name: "Tow Alarm", Description: "Motion/displacement detected while ignition is OFF."},
	{Category: "Queclink @Track", Code: "GTSPD", Name: "Speeding Alarm", Description: "Triggered when vehicle exceeds configured speed threshold."},
	{Category: "Queclink @Track", Code: "GTHBM", Name: "Harsh Behavior Monitoring", Description: "Harsh acceleration, harsh braking, or harsh cornering event report."},
	{Category: "Queclink @Track", Code: "GTSTT", Name: "Device Motion State", Description: "Reports motion state transitions (tow, idle, moving, rest)."},
	{Category: "Queclink @Track", Code: "GTBTC", Name: "Battery Charging Started", Description: "Internal backup battery charging started."},
	{Category: "Queclink @Track", Code: "GTSTC", Name: "Battery Charging Stopped", Description: "Internal backup battery charging stopped."},
	{Category: "Queclink @Track", Code: "GTERI", Name: "External / BLE / 1-Wire Report", Description: "Extended sensor mask reporting UART, CAN, 1-Wire Dallas, or BLE beacon payloads."},
	{Category: "Queclink @Track", Code: "GTHBD", Name: "Heartbeat", Description: "Keepalive heartbeat packet expecting +SACK:GTHBD,<proto_ver>,<count>$."},
}

var gt06Protocols = []Entry{
	{Category: "Concox GT06", Code: "0x01", Name: "Login Message", Description: "Initial 8-byte BCD IMEI identification packet sent immediately after TCP connect."},
	{Category: "Concox GT06", Code: "0x12", Name: "GPS Location Data", Description: "Legacy 18-byte GPS/LBS positioning frame (0x78 0x78 start bits) with course/hemisphere status."},
	{Category: "Concox GT06", Code: "0x13", Name: "Heartbeat Status", Description: "Keepalive status packet carrying terminal info, voltage level, and GSM RSSI bars."},
	{Category: "Concox GT06", Code: "0x15", Name: "Command Response (Legacy)", Description: "ASCII terminal command response carrying server flag and command output text."},
	{Category: "Concox GT06", Code: "0x16", Name: "GPS + LBS Alarm", Description: "Combined location + alarm code frame (SOS, power cut, vibration, shock)."},
	{Category: "Concox GT06", Code: "0x21", Name: "Extended Command Response", Description: "Online command response carrying server flag, ASCII/UTF-16BE encoding byte, and output text."},
	{Category: "Concox GT06", Code: "0x22", Name: "Extended GPS Location (GT06N/E)", Description: "Modern Concox GPS location packet including ACC ignition, data upload mode, and mileage."},
	{Category: "Concox GT06", Code: "0x26", Name: "Extended GPS Alarm", Description: "Extended alarm packet with language and terminal alarm flags."},
	{Category: "Concox GT06", Code: "0x27", Name: "4G LTE GPS + LBS Alarm", Description: "4G Concox/Jimi LTE alarm packet with 1B/2B MNC cell IDs, terminal status, alarm code, and mileage."},
	{Category: "Concox GT06", Code: "0x80", Name: "Server Command Request", Description: "Downlink server command packet carrying server flag and ASCII command payload."},
	{Category: "Concox GT06", Code: "0xA0", Name: "4G LTE GPS + LBS Location", Description: "4G Concox/Jimi LTE positioning packet supporting 4B LAC, 8B Cell ID, ACC, and mileage."},
}

var calampMessages = []Entry{
	{Category: "CalAmp LMDirect", Code: "LMDirect_Type0", Name: "Null Heartbeat", Description: "Service type 0/1 Null message used as a lightweight link keepalive or heartbeat."},
	{Category: "CalAmp LMDirect", Code: "LMDirect_Type1", Name: "ACK / NAK", Description: "Acknowledgment / negative acknowledgment message confirming delivery of a sequenced packet."},
	{Category: "CalAmp LMDirect", Code: "LMDirect_Type1_Ack", Name: "Server Acknowledged Reply", Description: "Service type 2, message type 1 server ACK required to halt UDP retransmission storms."},
	{Category: "CalAmp LMDirect", Code: "LMDirect_Type2", Name: "Event Report", Description: "Primary UDP/TCP GNSS + accumulator + programmable Peg event report."},
	{Category: "CalAmp LMDirect", Code: "LMDirect_Type3", Name: "ID Report", Description: "Unit identification, ESN/IMEI, firmware version, and script version report."},
	{Category: "CalAmp LMDirect", Code: "LMDirect_Type8", Name: "Locate Report", Description: "Immediate/polled GNSS locate report sharing core kinematics header without event accumulators."},
	{Category: "CalAmp LMDirect", Code: "LMDirect_Type10", Name: "Mini Event Report", Description: "Compressed 19-byte GNSS + input/event report for low-overhead cellular links."},
}

// Explain searches Teltonika IO IDs, Queclink report codes, GT06 protocol bytes,
// CalAmp types, and 15-digit IMEIs (checking Luhn Modulo-10 validity).
func Explain(query string) []Entry {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil
	}
	upper := strings.ToUpper(q)

	// 1. Explicit IMEI inspection if 15 digits
	cleanIMEI := strings.NewReplacer("-", "", " ", "").Replace(q)
	if len(cleanIMEI) == 15 {
		if info, err := frame.ValidateIMEI(cleanIMEI); err == nil {
			status := "VALID Luhn check digit"
			if !info.Valid {
				status = "INVALID check digit (expected " + info.ExpectedDigit + ")"
			}
			return []Entry{{
				Category:    "IMEI",
				Code:        info.IMEI,
				Name:        status,
				Description: "TAC=" + info.TAC + " SNR=" + info.SNR + " Check=" + info.CheckDigit + " GT06-BCD=" + info.BCDEncodedHex,
			}}
		}
	}

	// 2. IO:<id> or plain integer IO ID lookup
	ioNumStr := strings.TrimPrefix(upper, "IO:")
	if n, err := strconv.Atoi(ioNumStr); err == nil && n >= 0 && n <= 65535 {
		if e, ok := LookupTeltonikaIO(uint16(n)); ok {
			return []Entry{{
				Category:    "Teltonika AVL IO (" + e.Category + ")",
				Code:        "IO:" + strconv.Itoa(int(e.ID)),
				Name:        e.Name,
				Unit:        e.Unit,
				Description: e.Description + " (" + e.Bytes + "B " + e.ValueType + ")",
			}}
		}
	}

	// 3. Exact or substring match across all protocol dictionaries
	var out []Entry
	for _, list := range [][]Entry{queclinkReports, gt06Protocols, calampMessages} {
		for _, item := range list {
			if strings.EqualFold(item.Code, q) ||
				strings.Contains(strings.ToUpper(item.Code), upper) ||
				strings.Contains(strings.ToUpper(item.Name), upper) ||
				strings.Contains(strings.ToUpper(item.Description), upper) {
				out = append(out, item)
			}
		}
	}
	for _, e := range teltonikaIOList {
		code := "IO:" + strconv.Itoa(int(e.ID))
		if strings.Contains(strings.ToUpper(e.Name), upper) ||
			strings.Contains(strings.ToUpper(e.Category), upper) ||
			strings.Contains(strings.ToUpper(e.Description), upper) {
			out = append(out, Entry{
				Category:    "Teltonika AVL IO (" + e.Category + ")",
				Code:        code,
				Name:        e.Name,
				Unit:        e.Unit,
				Description: e.Description,
			})
			if len(out) >= 25 {
				break
			}
		}
	}
	return out
}
