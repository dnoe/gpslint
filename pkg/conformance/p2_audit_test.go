package conformance

import (
	"context"
	"testing"
)

func TestRequireAuthAndStrictBillingFailWithoutAPIKey(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name string
		cfg  Config
	}{
		{
			name: "require_auth_no_profile_no_key",
			cfg: Config{
				BaseURL:     "http://127.0.0.1:1",
				RequireAuth: true,
			},
		},
		{
			name: "zero_cost_strict_billing_no_key",
			cfg: Config{
				BaseURL:       "http://127.0.0.1:1",
				Profile:       "zero-cost",
				StrictBilling: true,
			},
		},
		{
			name: "all_strict_billing_no_key",
			cfg: Config{
				BaseURL:       "http://127.0.0.1:1",
				Profile:       "all",
				StrictBilling: true,
			},
		},
		{
			name: "offline_require_auth_no_key",
			cfg: Config{
				Profile:     "offline",
				RequireAuth: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := Run(ctx, tc.cfg)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if rep.OK() {
				t.Fatalf("expected report to fail without API key, got passed=%d failed=%d", rep.Passed, rep.Failed)
			}
			found := false
			for _, r := range rep.Results {
				if r.Name == "auth/api_key_required" && !r.Passed {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected auth/api_key_required failure in results")
			}
		})
	}
}

func TestZeroValueGoldenAssertionsEnforced(t *testing.T) {
	corpus, err := LoadCorpus()
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	foundZeroLat := false
	for _, gc := range corpus.Cases {
		if gc.ExpectLatE7 != nil && *gc.ExpectLatE7 == 0 {
			foundZeroLat = true
			break
		}
	}
	if !foundZeroLat {
		t.Fatalf("expected at least one golden case with ExpectLatE7 pointing to 0")
	}
}
