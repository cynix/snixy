package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestConfigLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snixy.yaml")
	const contents = `---
tailnets:
  home: {}
  work:
    hostname: edge-work
    auth_key: env:SNIXY_WORK_KEY
  lab:
    auth_key: file:$CREDENTIALS_DIRECTORY/lab.key
routes:
  - listen: :8443
    sni:
      - a.example.com
      - b.example.com
      - '/^\d+\.example\.com$/'
      - '/^\D+\.example\.com$/'
    dial: named:443
  - listen: :8443
    dial: fallback:443
    proxy: true
    tailnet: work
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
		{Listen: ":8443", SNI: []string{"a.example.com", "b.example.com", `/^\d+\.example\.com$/`, `/^\D+\.example\.com$/`}, Dial: "named:443"},
		{Listen: ":8443", Dial: "fallback:443", Proxy: true, Tailnet: "work"},
		{Listen: "127.0.0.1:9000", SNI: []string{}, Dial: "plain:9000"},
	}
	if !reflect.DeepEqual(config.Routes, want) {
		t.Errorf("routes = %#v, want %#v", config.Routes, want)
	}

	wantTailnets := map[string]TailnetConfig{
		"home": {},
		"work": {Hostname: "edge-work", AuthKey: "env:SNIXY_WORK_KEY"},
		"lab":  {AuthKey: "file:$CREDENTIALS_DIRECTORY/lab.key"},
	}
	if !reflect.DeepEqual(config.Tailnets, wantTailnets) {
		t.Errorf("tailnets = %#v, want %#v", config.Tailnets, wantTailnets)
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

func TestConfigDuplicate(t *testing.T) {
	const contents = `---
routes:
  - listen: :8443
    sni: [Example.COM]
    dial: first:443
  - listen: %s
    sni: [%s]
    dial: second:443
`
	for _, tc := range []struct {
		name, listen, sni string
		wantError         bool
	}{
		{"exact duplicate on the same listener", ":8443", "Example.COM", true},
		{"case collision on the same listener", ":8443", "example.com", true},
		{"case variants on separate listeners", ":9443", "example.com", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "snixy.yaml")
			if err := os.WriteFile(path, fmt.Appendf(nil, contents, tc.listen, tc.sni), 0600); err != nil {
				t.Fatal(err)
			}

			var config Config
			err := config.Load(path)

			if tc.wantError {
				const want = `duplicate SNI name "example.com" on listener ":8443"`
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("Load() error = %v, want %q", err, want)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}
