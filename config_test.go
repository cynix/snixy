package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestConfigLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snixy.yaml")
	const contents = `---
routes:
  - listen: :8443
    sni:
      - a.example.com
      - b.example.com
    dial: named:443
  - listen: :8443
    dial: fallback:443
  - listen: 127.0.0.1:9000
    sni: []
    dial: plain:9000
`
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}

	var config Config
	if err := config.Load(path); err != nil {
		t.Fatal(err)
	}

	want := []Route{
		{Listen: ":8443", SNI: []string{"a.example.com", "b.example.com"}, Dial: "named:443"},
		{Listen: ":8443", Dial: "fallback:443"},
		{Listen: "127.0.0.1:9000", SNI: []string{}, Dial: "plain:9000"},
	}
	if !reflect.DeepEqual(config.Routes, want) {
		t.Errorf("routes = %#v, want %#v", config.Routes, want)
	}
}

func TestConfigMissing(t *testing.T) {
	var config Config
	err := config.Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Load() error = %v, want a file-not-found error", err)
	}
}

func TestConfigInvalid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invalid.yaml")
	if err := os.WriteFile(path, []byte("routes: [\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var config Config
	if err := config.Load(path); err == nil {
		t.Error("Load() succeeded with malformed YAML")
	}
}
