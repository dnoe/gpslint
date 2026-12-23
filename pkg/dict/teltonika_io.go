package dict

import "sort"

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

// coreTeltonikaIO contains explicit official Teltonika FMB/FMC AVL IO entries.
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
	{ID: 20, Name: "BLE Battery #2", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "BLE sensor #2 battery state of charge percentage."},
	{ID: 21, Name: "GSM Signal", Category: "Modem", ValueType: "Unsigned", Bytes: "1", Unit: "0..5", Description: "Cellular RSSI bar level from 0 (none) to 5 (max)."},
	{ID: 22, Name: "BLE Battery #3", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "BLE sensor #3 battery state of charge percentage."},
	{ID: 23, Name: "BLE Battery #4", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "BLE sensor #4 battery state of charge percentage."},
	{ID: 24, Name: "Speed", Category: "GNSS", ValueType: "Unsigned", Bytes: "2", Unit: "km/h", Description: "Vehicle speed in km/h."},
	{ID: 25, Name: "BLE Temperature #1", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Teltonika EYE / BLE sensor channel 1 temperature (C * 100)."},
	{ID: 26, Name: "BLE Temperature #2", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Teltonika EYE / BLE sensor channel 2 temperature (C * 100)."},
	{ID: 27, Name: "BLE Temperature #3", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Teltonika EYE / BLE sensor channel 3 temperature (C * 100)."},
	{ID: 28, Name: "BLE Temperature #4", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Teltonika EYE / BLE sensor channel 4 temperature (C * 100)."},
	{ID: 29, Name: "BLE Battery #1", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "BLE sensor #1 battery state of charge percentage."},
	{ID: 30, Name: "Number of DTC", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Description: "Count of active Diagnostic Trouble Codes (DTC) reported over OBD-II."},
	{ID: 31, Name: "Engine Load", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Calculated engine load value (PID 0x04, 0..100%)."},
	{ID: 32, Name: "Engine Coolant Temperature", Category: "CAN / OBD", ValueType: "Signed", Bytes: "1", Unit: "C", Description: "OBD-II engine coolant temperature (-40..215 C)."},
	{ID: 33, Name: "Short Fuel Trim 1", Category: "CAN / OBD", ValueType: "Signed", Bytes: "1", Unit: "%", Description: "Short term fuel trim Bank 1 (PID 0x06)."},
	{ID: 34, Name: "Fuel Pressure", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "kPa", Description: "OBD-II fuel gauge pressure (PID 0x0A)."},
	{ID: 35, Name: "Intake MAP", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Unit: "kPa", Description: "Intake manifold absolute pressure (PID 0x0B)."},
	{ID: 36, Name: "Engine RPM (OBD)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "rpm", Description: "Engine rotational speed via OBD-II (PID 0x0C)."},
	{ID: 37, Name: "Vehicle Speed (OBD)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Unit: "km/h", Description: "Vehicle speed read via OBD-II PID 0x0D."},
	{ID: 38, Name: "Timing Advance", Category: "CAN / OBD", ValueType: "Signed", Bytes: "1", Unit: "deg", Description: "Ignition timing advance before TDC (PID 0x0E)."},
	{ID: 39, Name: "Intake Air Temperature", Category: "CAN / OBD", ValueType: "Signed", Bytes: "1", Unit: "C", Description: "Intake air temperature (PID 0x0F)."},
	{ID: 40, Name: "MAF Air Flow Rate", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "g/s", Scale: "0.01", Description: "Mass air flow sensor rate (PID 0x10)."},
	{ID: 41, Name: "Throttle Position", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Absolute throttle valve position (PID 0x11)."},
	{ID: 42, Name: "Run Time Since Engine Start", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "s", Description: "Seconds elapsed since engine start (PID 0x1F)."},
	{ID: 43, Name: "Distance Traveled MIL On", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "km", Description: "Distance traveled with Malfunction Indicator Lamp active (PID 0x21)."},
	{ID: 44, Name: "Relative Fuel Rail Pressure", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "kPa", Description: "Fuel rail pressure relative to manifold vacuum (PID 0x22)."},
	{ID: 45, Name: "Direct Fuel Rail Pressure", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "kPa", Description: "Diesel/GDI direct injection fuel rail pressure (PID 0x23)."},
	{ID: 46, Name: "Commanded EGR", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Commanded Exhaust Gas Recirculation percentage (PID 0x2C)."},
	{ID: 47, Name: "EGR Error", Category: "CAN / OBD", ValueType: "Signed", Bytes: "1", Unit: "%", Description: "EGR tracking error percentage (PID 0x2D)."},
	{ID: 48, Name: "Fuel Level (OBD)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Fuel tank level input percentage from OBD-II (PID 0x2F)."},
	{ID: 49, Name: "Distance Since Codes Cleared", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "km", Description: "Distance driven since DTCs cleared (PID 0x31)."},
	{ID: 50, Name: "Barometric Pressure", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Unit: "kPa", Description: "Absolute barometric atmospheric pressure (PID 0x33)."},
	{ID: 51, Name: "Control Module Voltage", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "mV", Description: "ECU control module power supply voltage (PID 0x42)."},
	{ID: 52, Name: "Absolute Load Value", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "%", Description: "Absolute OBD engine load value (PID 0x43)."},
	{ID: 53, Name: "Ambient Air Temperature", Category: "CAN / OBD", ValueType: "Signed", Bytes: "1", Unit: "C", Description: "Ambient external air temperature (PID 0x46)."},
	{ID: 54, Name: "Time Run with MIL On", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "min", Description: "Minutes engine has run with MIL active (PID 0x4D)."},
	{ID: 55, Name: "Time Since DTCs Cleared", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "min", Description: "Minutes elapsed since DTCs cleared (PID 0x4E)."},
	{ID: 56, Name: "Absolute Fuel Rail Pressure", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "kPa", Description: "Fuel rail absolute pressure (PID 0x59)."},
	{ID: 57, Name: "Hybrid Battery Remaining", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Hybrid/EV battery pack remaining life (PID 0x5B)."},
	{ID: 58, Name: "Engine Oil Temperature", Category: "CAN / OBD", ValueType: "Signed", Bytes: "1", Unit: "C", Description: "Engine lubricating oil temperature (PID 0x5C)."},
	{ID: 59, Name: "Fuel Injection Timing", Category: "CAN / OBD", ValueType: "Signed", Bytes: "2", Unit: "deg", Scale: "0.01", Description: "Fuel injection timing offset (PID 0x5D)."},
	{ID: 60, Name: "Fuel Rate (OBD)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "L/h", Scale: "0.05", Description: "Engine fuel consumption rate via OBD-II (PID 0x5E)."},
	{ID: 66, Name: "External Voltage", Category: "Power", ValueType: "Unsigned", Bytes: "2", Unit: "mV", Description: "Vehicle main alternator / battery voltage in millivolts."},
	{ID: 67, Name: "Battery Voltage", Category: "Power", ValueType: "Unsigned", Bytes: "2", Unit: "mV", Description: "Tracker internal backup battery voltage in millivolts."},
	{ID: 68, Name: "Battery Current", Category: "Power", ValueType: "Unsigned", Bytes: "2", Unit: "mA", Description: "Internal backup battery charge current in milliamps."},
	{ID: 69, Name: "GNSS Status", Category: "GNSS", ValueType: "Unsigned", Bytes: "1", Description: "0=OFF, 1=ON with fix, 2=ON without fix, 3=Sleep."},
	{ID: 70, Name: "PCB Temperature", Category: "System", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.1", Description: "Internal modem PCB temperature."},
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
	{ID: 102, Name: "Engine Worktime (CAN)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "4", Unit: "min", Description: "Cumulative engine runtime from CAN adapter."},
	{ID: 103, Name: "Engine Worktime (Counted)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "4", Unit: "min", Description: "Counted engine runtime from CAN adapter."},
	{ID: 104, Name: "BLE Humidity #3", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Unit: "%RH", Scale: "0.1", Description: "Teltonika EYE sensor #3 relative humidity."},
	{ID: 105, Name: "Total Mileage (Counted)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "4", Unit: "m", Description: "Calculated cumulative CAN odometer distance."},
	{ID: 106, Name: "BLE Humidity #4", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Unit: "%RH", Scale: "0.1", Description: "Teltonika EYE sensor #4 relative humidity."},
	{ID: 107, Name: "Fuel Consumed (Counted)", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "4", Unit: "L", Scale: "0.1", Description: "Calculated fuel consumed over CAN."},
	{ID: 113, Name: "Battery Level", Category: "Power", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Internal backup battery state of charge percentage (0..100)."},
	{ID: 115, Name: "Engine Temperature (CAN)", Category: "CAN / OBD", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.1", Description: "Coolant / engine temperature * 10."},
	{ID: 175, Name: "Auto Geofence", Category: "Geofence", ValueType: "Unsigned", Bytes: "1", Description: "Auto Geofence state (0=target left zone, 1=target entered zone)."},
	{ID: 179, Name: "Digital Output 1", Category: "Digital IO", ValueType: "Unsigned", Bytes: "1", Description: "Commanded state of Digital Output 1 (immobilizer/relay)."},
	{ID: 180, Name: "Digital Output 2", Category: "Digital IO", ValueType: "Unsigned", Bytes: "1", Description: "Commanded state of Digital Output 2."},
	{ID: 181, Name: "GNSS PDOP", Category: "GNSS", ValueType: "Unsigned", Bytes: "2", Scale: "0.1", Description: "GNSS Position Dilution of Precision (value * 10)."},
	{ID: 182, Name: "GNSS HDOP", Category: "GNSS", ValueType: "Unsigned", Bytes: "2", Scale: "0.1", Description: "GNSS Horizontal Dilution of Precision (value * 10)."},
	{ID: 195, Name: "Driver 1 Card ID MSB", Category: "Tachograph", ValueType: "Unsigned", Bytes: "8", Description: "Tachograph Driver 1 card identifier (upper 8 bytes)."},
	{ID: 196, Name: "Driver 1 Card ID LSB", Category: "Tachograph", ValueType: "Unsigned", Bytes: "8", Description: "Tachograph Driver 1 card identifier (lower 8 bytes)."},
	{ID: 197, Name: "Driver 2 Card ID MSB", Category: "Tachograph", ValueType: "Unsigned", Bytes: "8", Description: "Tachograph Driver 2 card identifier (upper 8 bytes)."},
	{ID: 198, Name: "Driver 2 Card ID LSB", Category: "Tachograph", ValueType: "Unsigned", Bytes: "8", Description: "Tachograph Driver 2 card identifier (lower 8 bytes)."},
	{ID: 199, Name: "Trip Odometer", Category: "Odometer", ValueType: "Unsigned", Bytes: "4", Unit: "m", Description: "Distance traveled since trip start / ignition on."},
	{ID: 200, Name: "Sleep Mode", Category: "System", ValueType: "Unsigned", Bytes: "1", Description: "0=No Sleep, 1=GPS Sleep, 2=Deep Sleep, 3=Online Deep Sleep, 4=Ultra Sleep."},
	{ID: 201, Name: "LLS 1 Fuel Level", Category: "Fuel Sensors", ValueType: "Unsigned", Bytes: "2", Description: "RS-232/485 Fuel Level Sensor 1 reading."},
	{ID: 202, Name: "LLS 1 Temperature", Category: "Fuel Sensors", ValueType: "Signed", Bytes: "1", Unit: "C", Description: "Fuel Level Sensor 1 temperature reading."},
	{ID: 203, Name: "LLS 2 Fuel Level", Category: "Fuel Sensors", ValueType: "Unsigned", Bytes: "2", Description: "RS-232/485 Fuel Level Sensor 2 reading."},
	{ID: 204, Name: "LLS 2 Temperature", Category: "Fuel Sensors", ValueType: "Signed", Bytes: "1", Unit: "C", Description: "Fuel Level Sensor 2 temperature reading."},
	{ID: 205, Name: "GSM Cell ID", Category: "Modem", ValueType: "Unsigned", Bytes: "2", Description: "Serving cellular base station Cell ID."},
	{ID: 206, Name: "GSM Area Code (LAC)", Category: "Modem", ValueType: "Unsigned", Bytes: "2", Description: "Serving cellular Location Area Code."},
	{ID: 207, Name: "RFID", Category: "Driver ID", ValueType: "Unsigned", Bytes: "8", Description: "1-Wire / Wiegand RFID driver badge ID."},
	{ID: 218, Name: "IMSI", Category: "Modem", ValueType: "Unsigned", Bytes: "8", Description: "SIM card International Mobile Subscriber Identity (IMSI)."},
	{ID: 219, Name: "CCID Part 1", Category: "Modem", ValueType: "Unsigned", Bytes: "8", Description: "SIM ICCID part 1 (upper bytes)."},
	{ID: 220, Name: "CCID Part 2", Category: "Modem", ValueType: "Unsigned", Bytes: "8", Description: "SIM ICCID part 2 (middle bytes)."},
	{ID: 221, Name: "CCID Part 3", Category: "Modem", ValueType: "Unsigned", Bytes: "8", Description: "SIM ICCID part 3 (lower bytes)."},
	{ID: 235, Name: "Oil Level", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "1", Description: "Engine oil level status indicator."},
	{ID: 236, Name: "Axis Events", Category: "Accelerometer", ValueType: "Unsigned", Bytes: "1", Description: "Accelerometer wakeup/motion event flag."},
	{ID: 237, Name: "Network Type", Category: "Modem", ValueType: "Unsigned", Bytes: "1", Description: "Serving cellular network generation (0=3G, 1=2G, 2=4G/LTE)."},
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
	{ID: 270, Name: "BLE Fuel Level #1", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "Wireless BLE / LLS fuel sensor #1 raw fuel level."},
	{ID: 271, Name: "BLE Fuel Frequency #1", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "Wireless BLE fuel sensor #1 frequency reading."},
	{ID: 272, Name: "BLE Fuel Temperature #1", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Description: "Wireless BLE fuel sensor #1 temperature."},
	{ID: 273, Name: "BLE Fuel Level #2", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "Wireless BLE / LLS fuel sensor #2 raw fuel level."},
	{ID: 274, Name: "BLE Fuel Frequency #2", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "Wireless BLE fuel sensor #2 frequency reading."},
	{ID: 275, Name: "BLE Fuel Temperature #2", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Description: "Wireless BLE fuel sensor #2 temperature."},
	{ID: 276, Name: "BLE Fuel Level #3", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "Wireless BLE / LLS fuel sensor #3 raw fuel level."},
	{ID: 277, Name: "BLE Fuel Frequency #3", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "Wireless BLE fuel sensor #3 frequency reading."},
	{ID: 278, Name: "BLE Fuel Temperature #3", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Description: "Wireless BLE fuel sensor #3 temperature."},
	{ID: 279, Name: "BLE Fuel Level #4", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "Wireless BLE / LLS fuel sensor #4 raw fuel level."},
	{ID: 280, Name: "BLE Fuel Frequency #4", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "Wireless BLE fuel sensor #4 frequency reading."},
	{ID: 281, Name: "BLE Fuel Temperature #4", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Description: "Wireless BLE fuel sensor #4 temperature."},
	{ID: 282, Name: "Fault Codes", Category: "CAN / OBD", ValueType: "Bytes", Bytes: "NX", Description: "Active OBD-II / J1939 Diagnostic Trouble Codes (DTC) variable-length payload."},
	{ID: 331, Name: "BLE 1 Custom 1", Category: "BLE Sensors", ValueType: "Bytes", Bytes: "NX", Description: "BLE sensor #1 / EYE custom payload slot 1."},
	{ID: 332, Name: "BLE 2 Custom 1", Category: "BLE Sensors", ValueType: "Bytes", Bytes: "NX", Description: "BLE sensor #2 / EYE custom payload slot 1."},
	{ID: 333, Name: "BLE 3 Custom 1", Category: "BLE Sensors", ValueType: "Bytes", Bytes: "NX", Description: "BLE sensor #3 / EYE custom payload slot 1."},
	{ID: 334, Name: "BLE 4 Custom 1", Category: "BLE Sensors", ValueType: "Bytes", Bytes: "NX", Description: "BLE sensor #4 / EYE custom payload slot 1."},
	{ID: 380, Name: "Digital Output 3", Category: "Digital IO", ValueType: "Unsigned", Bytes: "1", Description: "Commanded state of Digital Output 3."},
	{ID: 381, Name: "Ground Sense", Category: "Digital IO", ValueType: "Unsigned", Bytes: "1", Description: "Negative ground input sensor."},
	{ID: 385, Name: "BLE Beacon", Category: "BLE Sensors", ValueType: "Bytes", Bytes: "NX", Description: "iBeacon / Eddystone / EYE Beacon list with MAC, RSSI, major/minor & sensor payload (NX)."},
	{ID: 387, Name: "ISO6709 Coordinates", Category: "GNSS", ValueType: "Bytes", Bytes: "NX", Description: "ISO 6709 formatted GNSS string."},
	{ID: 389, Name: "OBD OEM Total Mileage", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "4", Unit: "km", Description: "OEM vehicle odometer read over OBD-II / CAN."},
	{ID: 390, Name: "OBD OEM Fuel Level", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "L", Scale: "0.1", Description: "OEM fuel volume read over OBD-II."},
	{ID: 391, Name: "OBD OEM Remaining Distance", Category: "CAN / OBD", ValueType: "Unsigned", Bytes: "2", Unit: "km", Description: "Estimated remaining range reported by OEM ECU."},
	{ID: 449, Name: "Ignition On Counter", Category: "Ignition & Motion", ValueType: "Unsigned", Bytes: "4", Unit: "s", Description: "Cumulative engine/ignition runtime seconds."},
	{ID: 636, Name: "UMTS/LTE Cell ID", Category: "Modem", ValueType: "Unsigned", Bytes: "4", Description: "Extended 32-bit 4G LTE E-UTRAN Cell Identifier."},
	{ID: 10800, Name: "EYE Temperature #1", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Teltonika EYE Sensor #1 temperature (C * 100)."},
	{ID: 10801, Name: "EYE Temperature #2", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Teltonika EYE Sensor #2 temperature (C * 100)."},
	{ID: 10802, Name: "EYE Temperature #3", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Teltonika EYE Sensor #3 temperature (C * 100)."},
	{ID: 10803, Name: "EYE Temperature #4", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "C", Scale: "0.01", Description: "Teltonika EYE Sensor #4 temperature (C * 100)."},
	{ID: 10808, Name: "EYE Humidity #1", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Teltonika EYE Sensor #1 relative humidity (%)."},
	{ID: 10809, Name: "EYE Humidity #2", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Teltonika EYE Sensor #2 relative humidity (%)."},
	{ID: 10810, Name: "EYE Humidity #3", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Teltonika EYE Sensor #3 relative humidity (%)."},
	{ID: 10811, Name: "EYE Humidity #4", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "1", Unit: "%", Description: "Teltonika EYE Sensor #4 relative humidity (%)."},
	{ID: 10816, Name: "EYE Pitch #1", Category: "BLE Sensors", ValueType: "Signed", Bytes: "1", Unit: "deg", Description: "Teltonika EYE Sensor #1 pitch angle in degrees."},
	{ID: 10817, Name: "EYE Pitch #2", Category: "BLE Sensors", ValueType: "Signed", Bytes: "1", Unit: "deg", Description: "Teltonika EYE Sensor #2 pitch angle in degrees."},
	{ID: 10818, Name: "EYE Pitch #3", Category: "BLE Sensors", ValueType: "Signed", Bytes: "1", Unit: "deg", Description: "Teltonika EYE Sensor #3 pitch angle in degrees."},
	{ID: 10819, Name: "EYE Pitch #4", Category: "BLE Sensors", ValueType: "Signed", Bytes: "1", Unit: "deg", Description: "Teltonika EYE Sensor #4 pitch angle in degrees."},
	{ID: 10820, Name: "EYE Roll #1", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "deg", Description: "Teltonika EYE Sensor #1 roll angle in degrees."},
	{ID: 10821, Name: "EYE Roll #2", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "deg", Description: "Teltonika EYE Sensor #2 roll angle in degrees."},
	{ID: 10822, Name: "EYE Roll #3", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "deg", Description: "Teltonika EYE Sensor #3 roll angle in degrees."},
	{ID: 10823, Name: "EYE Roll #4", Category: "BLE Sensors", ValueType: "Signed", Bytes: "2", Unit: "deg", Description: "Teltonika EYE Sensor #4 roll angle in degrees."},
	{ID: 10828, Name: "EYE Battery Voltage #1", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Unit: "mV", Description: "Teltonika EYE Sensor #1 battery voltage in millivolts."},
	{ID: 10829, Name: "EYE Battery Voltage #2", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Unit: "mV", Description: "Teltonika EYE Sensor #2 battery voltage in millivolts."},
	{ID: 10830, Name: "EYE Battery Voltage #3", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Unit: "mV", Description: "Teltonika EYE Sensor #3 battery voltage in millivolts."},
	{ID: 10831, Name: "EYE Battery Voltage #4", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Unit: "mV", Description: "Teltonika EYE Sensor #4 battery voltage in millivolts."},
	{ID: 10832, Name: "EYE Movement #1", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "Teltonika EYE Sensor #1 movement state and counter."},
	{ID: 10833, Name: "EYE Movement #2", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "Teltonika EYE Sensor #2 movement state and counter."},
	{ID: 10834, Name: "EYE Movement #3", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "Teltonika EYE Sensor #3 movement state and counter."},
	{ID: 10835, Name: "EYE Movement #4", Category: "BLE Sensors", ValueType: "Unsigned", Bytes: "2", Description: "Teltonika EYE Sensor #4 movement state and counter."},
	{ID: 11317, Name: "BLE Driver Name", Category: "Driver ID", ValueType: "Bytes", Bytes: "NX", Description: "Driver name reported by paired BLE beacon/card (NX)."},
}

var (
	teltonikaIOMap  map[uint16]TeltonikaIOEntry
	teltonikaIOList []TeltonikaIOEntry
)

func init() {
	teltonikaIOMap = make(map[uint16]TeltonikaIOEntry, 500)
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

	// Official Teltonika Manual Geofence Zones 01..20 (IDs 155..174).
	addRange(155, 174, "Manual Geofence Zone", "Geofence", "Unsigned", "1", "", "Manual Geofence zone 01..20 event state (0=left, 1=entered, 2=overspeed end, 3=overspeed start).")

	ids := make([]int, 0, len(teltonikaIOMap))
	for id := range teltonikaIOMap {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	teltonikaIOList = make([]TeltonikaIOEntry, 0, len(ids))
	for _, id := range ids {
		teltonikaIOList = append(teltonikaIOList, teltonikaIOMap[uint16(id)])
	}
}

func formatIndexedName(prefix string, n int) string {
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

// AllTeltonikaIO returns all known Teltonika AVL IO dictionary entries sorted by ID.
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
