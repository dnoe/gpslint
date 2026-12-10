package conformance

import (
	"context"
	"testing"
)

func TestOfflineGoldenSuite(t *testing.T) {
	rep, err := Run(context.Background(), Config{Profile: "offline"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) < 110 {
		t.Fatalf("expected >= 110 conformance vectors, got %d", len(rep.Results))
	}
	for _, r := range rep.Results {
		if !r.Passed {
			t.Errorf("%s FAILED: %s", r.Name, r.Detail)
		}
	}
	if !rep.OK() {
		t.Fatalf("conformance report failed: passed=%d failed=%d", rep.Passed, rep.Failed)
	}
}
