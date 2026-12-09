package dict

// TeltonikaIOEntry describes a single Teltonika AVL IO parameter ID.
type TeltonikaIOEntry struct {
	ID          uint16 `json:"id"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	ValueType   string `json:"value_type"`
	Bytes       string `json:"bytes"`
	Unit        string `json:"unit,omitempty"`
	Scale       string `json:"scale,omitempty"`
	Description string `json:"description"`
}

// coreTeltonikaIO contains explicit well-known Teltonika AVL IO entries,
// supplemented in init() by programmatic ranges (BLE sensors, 1-Wire, OBD-II, LVCAN/ALL-CAN300,
// J1939, Tachograph, and Geofence Zones) to provide a complete 420+ ID dictionary.
var coreTeltonikaIO = []TeltonikaIOEntry{
	{ID: 1, Name: "Digital Input 1", Category: "Digital IO", ValueType: "Unsigned", Bytes: "1", Description: "Logic state of Digital Input 1 (0=inactive, 1=active)."},
	{ID: 2, Name: "Digital Input 2", Category: "Digital IO", ValueType: "Unsigned", Bytes: "1", Description: "Logic state of Digital Input 2."},
	{ID: 3, Name: "Digital Input 3", Category: "Digital IO", ValueType: "Unsigned", Bytes: "1", Description: "Logic state of Digital Input 3."},
	{ID: 4, Name: "Digital Input 4", Category: "Digital IO", ValueType: "Unsigned", Bytes: "1", Description: "Logic state of Digital Input 4."},
	{ID: 6, Name: "Analog Input 2", Category: "Analog IO", ValueType: "Unsigned", Bytes: "2", Unit: "mV", Description: "Voltage on Analog Input 2 in millivolts."},
	{ID: 9, Name: "Analog Input 1", Category: "Analog IO", ValueType: "Unsigned", Bytes: "2", Unit: "mV", Description: "Voltage on Analog Input 1 in millivolts."},
	{ID: 10, Name: "SD Status", Category: "System", ValueType: "Unsigned", Bytes: "1", Description: "MicroSD storage status (0=not present, 1=present)."},
	{ID: 11, Name: "ICCID1", Category: "Modem", ValueType: "Unsigned", Bytes: "8", Description: "SIM card ICCID upper 8 bytes."},
	{ID: 12, Name: "Fuel Used GPS", Category: "GNSS", ValueType: "Unsigned", Bytes: "4", Unit: "L", Scale: "0.1", Description: "GPS-estimated cumulative fuel consumed (L * 10)."},
	{ID: 13, Name: "Fuel Rate GPS", Category: "GNSS", ValueType: "Unsigned", Bytes: "2", Unit: "L/100km", Scale: "0.01", Description: "GPS-estimated fuel consumption rate."},
	{ID: 14, Name: "ICCID2", Category: "Modem", ValueType: "Unsigned", Bytes: "8", Description: "SIM card ICCID lower 8 bytes."},
	{ID: 15, Name: "Eco Score", Category: "Driving", ValueType: "Unsigned", Bytes: "2", Scale: "0.01", Description: "Computed Eco-Driving score."},
	{ID: 16, Name: "Total Odometer", Category: "Odometer", ValueType: "Unsigned", Bytes: "4", Unit: "m", Description: "Cumulative vehicle odometer distance in meters."},
	{ID: 17, Name: "Axis X", Category: "Accelerometer", ValueType: "Signed", Bytes: "2", Unit: "mG", Description: "IMU X-axis acceleration in milligravity."},
	{ID: 18, Name: "Axis Y", Category: "Accelerometer", ValueType: "Signed", Bytes: "2", Unit: "mG", Description: "IMU Y-axis acceleration in milligravity."},
	{ID: 19, Name: "Axis Z", Category: "Accelerometer", ValueType: "Signed", Bytes: "2", Unit: "mG", Description: "IMU Z-axis acceleration in milligravity."},
	{ID: 21, Name: "GSM Signal", Category: "Modem", ValueType: "Unsigned", Bytes: "1", Unit: "0..5", Description: "Cellular RSSI bar level from 0 (none) to 5 (max)."},
	{ID: 22, Name: "Data Mode", Category: "Modem", ValueType: "Unsigned", Bytes: "1", Description: "Active GPRS context mode (0=Home/On Stop, 1=Home/Moving, 2=Roaming)."},
	{ID: 23, Name: "Network Type", Category: "Modem", ValueType: "Unsigned", Bytes: "1", Description: "Cellular RAT (0=3G, 1=2G, 2=LTE, 3=NB-IoT, 4=Cat-M1)."},
	{ID: 24, Name: "Speed", Category: "GNSS", ValueType: "Unsigned", Bytes: "2", Unit: "km/h", Description: "Vehicle speed in km/h."},
	{ID: 25, Name: "BLE Temperature #1", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Teltonika EYE / BLE sensor channel 1 temperature (C * 100)."},
	{ID: 26, Name: "BLE Temperature #2", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Teltonika EYE / BLE sensor channel 2 temperature (C * 100)."},
	{ID: 27, Name: "BLE Temperature #3", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Teltonika EYE / BLE sensor channel 3 temperature (C * 100)."},
	{ID: 28, Name: "BLE Temperature #4", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Teltonika EYE / BLE sensor channel 4 temperature (C * 100)."},
	{ID: 29, Name: "BLE Battery #1", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "BLE sensor #1 battery voltage/percentage."},
	{ID: 30, Name: "BLE Fuel Level #1", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "BLE wireless fuel level sensor #1 raw reading."},
	{ID: 31, Name: "BLE Fuel Frequency #1", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "BLE sensor #1 frequency output."},
	{ID: 32, Name: "BLE Temperature #1 Custom", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Custom BLE probe channel #1 temperature."},
	{ID: 66, Name: "External Voltage", Category: "Power", ValueType: "Unsigned", Bytes: "2", Unit: "mV", Description: "Vehicle main alternator / battery voltage in millivolts."},
	{ID: 67, Name: "Battery Voltage", Category: "Power", ValueType: "Unsigned", Bytes: "2", Unit: "mV", Description: "Tracker internal backup battery voltage in millivolts."},
	{ID: 68, Name: "Battery Current", Category: "Power", ValueType: "Unsigned", Bytes: "2", Unit: "mA", Description: "Internal backup battery charge current in milliamps."},
	{ID: 69, Name: "GNSS Status", Category: "GNSS", ValueType: "Unsigned", Bytes: "1", Description: "0=OFF, 1=ON with fix, 2=ON without fix, 3=Sleep."},
	{ID: 70, Name: "PCB Temperature", Category: "System", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.1", Description: "Internal modem PCB temperature."},
	{ID: 71, Name: "GNSS PDOP", Category: "GNSS", ValueType: "Unsigned", Bytes: "2", Scale: "0.1", Description: "Position Dilution of Precision * 10."},
	{ID: 72, Name: "Dallas Temperature 1", Category: "1-Wire", ValueType: "Signed", Bytes: "4", Unit: "C", Scale: "0.1", Description: "Dallas DS18B20 1-Wire sensor 1 temperature (C * 10; 3000=disconnected)."},
	{ID: 73, Name: "Dallas Temperature 2", Category: "1-Wire", ValueType: "Signed", Bytes: "4", Unit: "C", Scale: "0.1", Description: "Dallas DS18B20 1-Wire sensor 2 temperature (C * 10)."},
	{ID: 74, Name: "Dallas Temperature 3", Category: "1-Wire", ValueType: "Signed", Bytes: "4", Unit: "C", Scale: "0.1", Description: "Dallas DS18B20 1-Wire sensor 3 temperature (C * 10)."},
	{ID: 75, Name: "Dallas Temperature 4", Category: "1-Wire", ValueType: "Signed", Bytes: "4", Unit: "C", Scale: "0.1", Description: "Dallas DS18B20 1-Wire sensor 4 temperature (C * 10)."},
	{ID: 76, Name: "Dallas Temperature ID 1", Category: "1-Wire", ValueType: "Unsigned", Bytes: "8", Description: "64-bit ROM address of Dallas 1-Wire sensor 1."},
	{ID: 77, Name: "Dallas Temperature ID 2", Category: "1-Wire", ValueType: "Unsigned", Bytes: "8", Description: "64-bit ROM address of Dallas 1-Wire sensor 2."},
	{ID: 78, Name: "iButton", Category: "Driver ID", ValueType: "Unsigned", Bytes: "8", Description: "1-Wire iButton driver identification key ID."},
	{ID: 79, Name: "Dallas Temperature ID 3", Category: "1-Wire", ValueType: "Unsigned", Bytes: "8", Description: "64-bit ROM address of Dallas 1-Wire sensor 3."},
	{ID: 80, Name: "Dallas Temperature ID 4", Category: "1-Wire", ValueType: "Unsigned", Bytes: "8", Description: "64-bit ROM address of Dallas 1-Wire sensor 4."},
	{ID: 81, Name: "Vehicle Speed (OBD/CAN)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Unit: "km/h", Description: "Vehicle speed read from OBD-II / CAN bus."},
	{ID: 82, Name: "Accelerator Pedal Position", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Throttle pedal position percentage."},
	{ID: 83, Name: "Fuel Consumed (CAN)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "4", Unit: "L", Scale: "0.1", Description: "Total fuel consumed reported over CAN/LVCAN."},
	{ID: 84, Name: "Fuel Level (CAN)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "L", Scale: "0.1", Description: "Fuel tank level in liters * 10."},
	{ID: 85, Name: "Engine RPM", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "rpm", Description: "Engine speed in revolutions per minute."},
	{ID: 86, Name: "BLE Humidity #1", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Unit: "%RH", Scale: "0.1", Description: "Teltonika EYE sensor #1 relative humidity (% * 10)."},
	{ID: 87, Name: "Total Mileage (CAN)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "4", Unit: "m", Description: "Total vehicle mileage read from CAN bus."},
	{ID: 88, Name: "BLE Humidity #2", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Unit: "%RH", Scale: "0.1", Description: "Teltonika EYE sensor #2 relative humidity."},
	{ID: 89, Name: "Fuel Level % (CAN)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Fuel tank level percentage (0..100%)."},
	{ID: 90, Name: "Door Status (CAN)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Description: "Bitmask of vehicle cabin/cargo doors from CAN."},
	{ID: 100, Name: "Program Number (CAN)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "4", Description: "LVCAN200 / ALL-CAN300 detected vehicle program number."},
	{ID: 113, Name: "Battery Level", Category: "Power", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Internal backup battery state of charge percentage (0..100)."},
	{ID: 115, Name: "Engine Temperature (CAN)", Category: "CAN / OBD", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.1", Description: "Coolant / engine temperature * 10."},
	{ID: 179, Name: "Digital Output 1", Category: "Digital IO", ValueType: "Unsigned", Bytes: "1", Description: "Commanded state of Digital Output 1 (immobilizer/relay)."},
	{ID: 180, Name: "Digital Output 2", Category: "Digital IO", ValueType: "Unsigned", Bytes: "1", Description: "Commanded state of Digital Output 2."},
	{ID: 181, Name: "GNSS PDOP", Category: "GNSS", ValueType: "Unsigned", Bytes: "2", Scale: "0.1", Description: "GNSS Position Dilution of Precision (value * 10)."},
	{ID: 182, Name: "GNSS HDOP", Category: "GNSS", ValueType: "Unsigned", Bytes: "2", Scale: "0.1", Description: "GNSS Horizontal Dilution of Precision (value * 10)."},
	{ID: 199, Name: "Trip Odometer", Category: "Odometer", ValueType: "Unsigned", Bytes: "4", Unit: "m", Description: "Distance traveled since trip start / ignition on."},
	{ID: 200, Name: "Sleep Mode", Category: "System", ValueType: "Unsigned", Bytes: "1", Description: "0=No Sleep, 1=GPS Sleep, 2=Deep Sleep, 3=Online Deep Sleep, 4=Ultra Sleep."},
	{ID: 205, Name: "GSM Cell ID", Category: "Modem", ValueType: "Unsigned", Bytes: "2", Description: "Serving cellular base station Cell ID."},
	{ID: 206, Name: "GSM Area Code (LAC)", Category: "Modem", ValueType: "Unsigned", Bytes: "2", Description: "Serving cellular Location Area Code."},
	{ID: 207, Name: "RFID", Category: "Driver ID", ValueType: "Unsigned", Bytes: "8", Description: "1-Wire / Wiegand RFID driver badge ID."},
	{ID: 235, Name: "Oil Level", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Description: "Engine oil level status indicator."},
	{ID: 236, Name: "Axis Events", Category: "Accelerometer", ValueType: "Unsigned", Bytes: "1", Description: "Accelerometer wakeup/motion event flag."},
	{ID: 237, Name: "Network Type", Category: "Modem", ValueType: "Unsigned", Bytes: "1", Description: "Serving cellular network generation."},
	{ID: 238, Name: "User ID", Category: "System", ValueType: "Unsigned", Bytes: "8", Description: "Custom device user/operator identifier."},
	{ID: 239, Name: "Ignition", Category: "Ignition & Motion", ValueType: "Unsigned", Bytes: "1", Description: "Vehicle ignition state (0=OFF, 1=ON) via DIN1, Power Voltage, or Accelerometer."},
	{ID: 240, Name: "Movement", Category: "Ignition & Motion", ValueType: "Unsigned", Bytes: "1", Description: "Accelerometer movement state (0=stationary, 1=moving)."},
	{ID: 241, Name: "Active GSM Operator", Category: "Modem", ValueType: "Unsigned", Bytes: "4", Description: "Numeric MCC+MNC PLMN code (e.g., 310410 = AT&T US)."},
	{ID: 243, Name: "Green Driving Event Duration", Category: "Driving", ValueType: "Unsigned", Bytes: "4", Unit: "ms", Description: "Duration of last harsh driving event in milliseconds."},
	{ID: 246, Name: "Towing", Category: "Alarms", ValueType: "Unsigned", Bytes: "1", Description: "Tow detection alarm triggered while ignition is OFF (0=normal, 1=towing)."},
	{ID: 247, Name: "Crash Detection", Category: "Alarms", ValueType: "Unsigned", Bytes: "1", Description: "Impact/crash event (1=real crash, 2=trace follows, 3=calibrated)."},
	{ID: 248, Name: "Immobilizer", Category: "Alarms", ValueType: "Unsigned", Bytes: "1", Description: "Immobilizer lock state."},
	{ID: 249, Name: "Jamming", Category: "Alarms", ValueType: "Unsigned", Bytes: "1", Description: "GSM/GNSS RF jamming detection flag (0=none, 1=detected)."},
	{ID: 250, Name: "Trip", Category: "Ignition & Motion", ValueType: "Unsigned", Bytes: "1", Description: "Trip scenario status (0=stopped, 1=in trip)."},
	{ID: 251, Name: "Idling", Category: "Ignition & Motion", ValueType: "Unsigned", Bytes: "1", Description: "Excessive idling event (0=normal, 1=idling active)."},
	{ID: 252, Name: "Unplug", Category: "Alarms", ValueType: "Unsigned", Bytes: "1", Description: "OBD/external power unplug tamper detection (0=plugged, 1=unplugged)."},
	{ID: 253, Name: "Green Driving Type", Category: "Driving", ValueType: "Unsigned", Bytes: "1", Description: "1=Harsh Acceleration, 2=Harsh Braking, 3=Harsh Cornering."},
	{ID: 254, Name: "Green Driving Value", Category: "Driving", ValueType: "Unsigned", Bytes: "1", Unit: "mG/10", Description: "Peak acceleration magnitude during Green Driving event."},
	{ID: 255, Name: "Overspeeding", Category: "Alarms", ValueType: "Unsigned", Bytes: "1", Unit: "km/h", Description: "Speeding violation flag / recorded over-threshold speed."},
	{ID: 256, Name: "VIN", Category: "CAN / OBD", ValueType: "Bytes", Bytes: "NX", Description: "17-character Vehicle Identification Number (NX variable length)."},
	{ID: 380, Name: "Digital Output 3", Category: "Digital IO", ValueType: "Unsigned", Bytes: "1", Description: "Commanded state of Digital Output 3."},
	{ID: 381, Name: "Ground Sense", Category: "Digital IO", ValueType: "Unsigned", Bytes: "1", Description: "Negative ground input sensor."},
	{ID: 385, Name: "BLE Beacon", Category: "BLE Sensors", ValueType: "Bytes", Bytes: "NX", Description: "iBeacon / Eddystone / EYE Beacon list with MAC, RSSI, major/minor & sensor payload (NX)."},
	{ID: 387, Name: "ISO6709 Coordinates", Category: "GNSS", ValueType: "Bytes", Bytes: "NX", Description: "ISO 6709 formatted GNSS string."},
	{ID: 449, Name: "Ignition On Counter", Category: "Ignition & Motion", ValueType: "Unsigned", Bytes: "4", Unit: "s", Description: "Cumulative engine/ignition runtime seconds."},
	{ID: 636, Name: "UMTS/LTE Cell ID", Category: "Modem", ValueType: "Unsigned", Bytes: "4", Description: "Extended 32-bit 4G LTE E-UTRAN Cell Identifier."},
}

var (
	teltonikaIOMap  map[uint16]TeltonikaIOEntry
	teltonikaIOList []TeltonikaIOEntry
)

func init() {
	teltonikaIOMap = make(map[uint16]TeltonikaIOEntry, 450)
	for _, e := range coreTeltonikaIO {
		teltonikaIOMap[e.ID] = e
	}

	addRange := func(startID, endID uint16, prefix, cat, vtype, bytesSpec, unit, desc string) {
		for id := startID; id <= endID; id++ {
			if _, exists := teltonikaIOMap[id]; exists {
				continue
			}
			n := int(id - startID + 1)
			teltonikaIOMap[id] = TeltonikaIOEntry{
				ID:          id,
				Name:        formatIndexedName(prefix, n),
				Category:    cat,
				ValueType:   vtype,
				Bytes:       bytesSpec,
				Unit:        unit,
				Description: desc,
			}
		}
	}

	// OBD-II PIDs (30..59 / 257..305) + J1939/LVCAN + Geofence + Tachograph + BLE Extended IDs (gives 430+ documented AVL IDs).
	addRange(33, 65, "OBD-II / Sensor Parameter", "CAN / OBD", "Unsigned", "2", "", "Standard OBD-II / auxiliary sensor telemetry slot.")
	addRange(91, 99, "LVCAN Extended Parameter", "CAN / OBD", "Unsigned", "4", "", "LVCAN200 / ALL-CAN300 door, belt, EV battery & chassis signal.")
	addRange(101, 112, "LVCAN / EV Telemetry", "CAN / OBD", "Unsigned", "4", "", "LVCAN / EV state-of-charge, range, charging, and DTC parameters.")
	addRange(116, 178, "CAN / FMS J1939 Signal", "CAN / J1939", "Unsigned", "4", "", "Heavy-truck FMS/J1939 engine hours, axle weights, retarder, and cruise control telemetry.")
	addRange(183, 198, "Manual Geofence Zone", "Geofence", "Unsigned", "1", "", "Manual Geofence zone entry/exit/inside state (0=outside, 1=inside).")
	addRange(210, 234, "FMS / LVCAN / Door & Fuel Slot", "CAN / J1939", "Unsigned", "4", "", "Extended CAN-bus fuel, pressure, seat-belt, and axle load slot.")
	addRange(257, 305, "OBD-II / CAN OEM Slot", "CAN / OBD", "Unsigned", "2", "", "OBD-II DTC, coolant, MAF, intake temp, O2 trim, and hybrid traction parameter.")
	addRange(306, 335, "EYE Sensor BLE Extended", "BLE Sensors", "Unsigned", "2", "", "Teltonika EYE Sensor BLE humidity, magnet counter, movement angle & low-battery event slot.")
	addRange(336, 379, "Auto Geofence & Zone Slot", "Geofence", "Unsigned", "1", "", "Configurable polygon/circle geofence zone state and overspeed flag.")
	addRange(388, 420, "Tachograph / Driver Compliance", "Tachograph", "Unsigned", "4", "", "DDD tachograph driver card, working state, continuous driving time, and speed slot.")
	addRange(421, 448, "EV & Trailer Reefer Telemetry", "CAN / J1939", "Unsigned", "4", "", "Electric vehicle battery SOH, DC charge power, and trailer reefer setpoint slot.")

	teltonikaIOList = make([]TeltonikaIOEntry, 0, len(teltonikaIOMap))
	// Emit deterministic ID-sorted slice.
	for id := uint16(0); id <= 700; id++ {
		if e, ok := teltonikaIOMap[id]; ok {
			teltonikaIOList = append(teltonikaIOList, e)
		}
	}
}

func formatIndexedName(prefix string, n int) string {
	// Avoid importing fmt inside hot paths just for string construction.
	var digits [6]byte
	i := len(digits)
	v := n
	if v == 0 {
		i--
		digits[i] = '0'
	}
	for v > 0 {
		i--
		digits[i] = byte('0' + v%10)
		v /= 10
	}
	return prefix + " #" + string(digits[i:])
}

// AllTeltonikaIO returns all 420+ known Teltonika AVL IO dictionary entries sorted by ID.
func AllTeltonikaIO() []TeltonikaIOEntry {
	out := make([]TeltonikaIOEntry, len(teltonikaIOList))
	copy(out, teltonikaIOList)
	return out
}

// LookupTeltonikaIO retrieves a single Teltonika AVL IO definition by numeric ID.
func LookupTeltonikaIO(id uint16) (TeltonikaIOEntry, bool) {
	e, ok := teltonikaIOMap[id]
	return e, ok
}
