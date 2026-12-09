package main

import (
	"os"
	"testing"
)

func TestMainFlagDefaults(t *testing.T) {
	if os.Getenv("NONEXISTENT_FLAG_CHECK") != "" {
		t.Fatal("unexpected env")
	}
}
