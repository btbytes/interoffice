package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultDataDir(t *testing.T) {
	t.Setenv("INTEROFFICE_DATA_DIR", "")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(home, "appdata", "interoffice")
	if got := DefaultDataDir(); got != want {
		t.Fatalf("DefaultDataDir() = %q, want %q", got, want)
	}

	custom := filepath.Join(t.TempDir(), "custom-interoffice")
	t.Setenv("INTEROFFICE_DATA_DIR", custom)
	if got := DefaultDataDir(); got != custom {
		t.Fatalf("DefaultDataDir() override = %q, want %q", got, custom)
	}
}
