package dict

import (
	"testing"

	"github.com/dnoe/gpslint/pkg/frame"
)

func TestDictionaryCountAndLookups(t *testing.T) {
	all := AllTeltonikaIO()
	if len(all) < 180 {
		t.Fatalf("expected >= 180 curated Teltonika AVL IO entries, got %d", len(all))
	}
	for _, want := range []uint16{16, 21, 25, 30, 66, 67, 72, 113, 155, 175, 195, 218, 239, 240, 256, 270, 282, 385, 389, 10800, 11317} {
		if _, ok := LookupTeltonikaIO(want); !ok {
			t.Fatalf("missing key Teltonika IO ID %d", want)
		}
	}
	if e, ok := LookupTeltonikaIO(195); !ok || e.Name != "Driver 1 Card ID MSB" || e.Bytes != "8" {
		t.Fatalf("unexpected IO:195 definition: %+v", e)
	}
	if e, ok := LookupTeltonikaIO(218); !ok || e.Name != "IMSI" || e.Bytes != "8" {
		t.Fatalf("unexpected IO:218 definition: %+v", e)
	}
	if e, ok := LookupTeltonikaIO(282); !ok || e.Name != "Fault Codes" || e.Bytes != "NX" {
		t.Fatalf("unexpected IO:282 definition: %+v", e)
	}
	if e, ok := LookupTeltonikaIO(30); !ok || e.Name != "Number of DTC" || e.Bytes != "1" {
		t.Fatalf("unexpected IO:30 definition: %+v", e)
	}
	if e, ok := LookupTeltonikaIO(155); !ok || e.Category != "Geofence" {
		t.Fatalf("unexpected IO:155 definition: %+v", e)
	}
	if matches := Explain("IO:239"); len(matches) != 1 || matches[0].Name != "Ignition" {
		t.Fatalf("unexpected Explain(IO:239): %+v", matches)
	}
	if matches := Explain("GTFRI"); len(matches) == 0 || matches[0].Code != "GTFRI" {
		t.Fatalf("unexpected Explain(GTFRI): %+v", matches)
	}
	if matches := Explain("350000000000006"); len(matches) != 1 || matches[0].Category != "IMEI" {
		t.Fatalf("unexpected Explain(IMEI): %+v", matches)
	}
	for _, e := range all {
		wantSigned := e.ValueType == "Signed"
		if gotSigned := frame.IsSignedTeltonikaIO(e.ID); gotSigned != wantSigned {
			t.Fatalf("IO %d (%s) ValueType=%q != IsSignedTeltonikaIO=%v", e.ID, e.Name, e.ValueType, gotSigned)
		}
	}
}
