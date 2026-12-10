package conformance

import (
	"embed"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/dnoe/gpslint/pkg/frame"
)

//go:embed testdata/*
var testdataFS embed.FS

// GoldenCase represents one protocol conformance vector.
type GoldenCase struct {
	Name              string         `json:"name"`
	Category          string         `json:"category"` // "teltonika", "queclink", "gt06", "calamp", "negative", "imei"
	Input             string         `json:"input"`
	Proto             frame.Protocol `json:"proto,omitempty"`
	ExpectOK          bool           `json:"expect_ok"`
	ExpectCRCOK       bool           `json:"expect_crc_ok"`
	ExpectProto       frame.Protocol `json:"expect_proto,omitempty"`
	ExpectIMEI        string         `json:"expect_imei,omitempty"`
	ExpectAckHex      string         `json:"expect_ack_hex,omitempty"`
	ExpectAckText     string         `json:"expect_ack_ascii,omitempty"`
	ExpectRecords     int            `json:"expect_records"`
	ExpectLatE7       int64          `json:"expect_lat_e7,omitempty"`
	ExpectLonE7       int64          `json:"expect_lon_e7,omitempty"`
	ExpectFixValid    *bool          `json:"expect_fix_valid,omitempty"`
	ExpectAlarmCode   uint8          `json:"expect_alarm_code,omitempty"`
	ExpectEvents      []string       `json:"expect_events,omitempty"`
	ExpectErrorCode   string         `json:"expect_error_code,omitempty"`
	ExpectCommandText string         `json:"expect_command_text,omitempty"`
	ExpectPublic      bool           `json:"expect_public,omitempty"`
}

// Corpus holds all embedded conformance test vectors (120+ cases).
type Corpus struct {
	Cases []GoldenCase
}

// LoadCorpus loads all embedded conformance JSON vector suites.
func LoadCorpus() (*Corpus, error) {
	entries, err := testdataFS.ReadDir("testdata")
	if err != nil {
		return nil, fmt.Errorf("read testdata: %w", err)
	}
	var all []GoldenCase
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		raw, err := testdataFS.ReadFile(filepath.Join("testdata", ent.Name()))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", ent.Name(), err)
		}
		var batch []GoldenCase
		if err := json.Unmarshal(raw, &batch); err != nil {
			return nil, fmt.Errorf("decode %s: %w", ent.Name(), err)
		}
		all = append(all, batch...)
	}
	return &Corpus{Cases: all}, nil
}
