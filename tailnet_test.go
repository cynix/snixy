package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testTailnetNode struct {
	conn net.Conn
}

func (node testTailnetNode) Dial(context.Context, string, string) (net.Conn, error) {
	return node.conn, nil
}

func (testTailnetNode) TailscaleIPs() (netip.Addr, netip.Addr) {
	return netip.MustParseAddr("100.101.102.103"), netip.MustParseAddr("fd7a:115c:a1e0::1234")
}

type connWithLocalAddr struct {
	net.Conn
	addr net.Addr
}

func (conn connWithLocalAddr) LocalAddr() net.Addr {
	return conn.addr
}

func TestTailnetDialer(t *testing.T) {
	for _, tc := range []struct {
		name string
		ip   string
		want bool
	}{
		{"embedded IPv4", "100.101.102.103", true},
		{"embedded IPv6", "fd7a:115c:a1e0::1234", true},
		{"host fallback", "127.0.0.1", false},
		{"other Tailscale node", "100.101.102.104", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, peer := net.Pipe()
			defer client.Close()
			defer peer.Close()

			if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}

			node := testTailnetNode{conn: connWithLocalAddr{Conn: client, addr: &net.TCPAddr{IP: net.ParseIP(tc.ip)}}}
			conn, err := tailnetDialer(node)(t.Context(), "tcp", "caddy:443")

			if tc.want {
				if err != nil || conn == nil {
					t.Fatalf("tailnet dial returned %v, %v, want a connection", conn, err)
				}
				return
			}

			if err == nil || conn != nil {
				t.Fatalf("tailnet dial returned %v, %v, want an error", conn, err)
			}

			var data [1]byte
			if _, err := peer.Read(data[:]); err != io.EOF {
				t.Errorf("peer read returned %v, want EOF", err)
			}
		})
	}
}

func TestNewTailnetNodes(t *testing.T) {
	t.Setenv("TS_AUTHKEY", "")
	t.Setenv("TS_AUTH_KEY", "")
	t.Setenv("TS_CLIENT_SECRET", "")
	t.Setenv("SNIXY_WORK_KEY", "work-test-key")

	dir := t.TempDir()
	t.Setenv("STATE_DIRECTORY", dir)
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if err := os.WriteFile(filepath.Join(dir, "lab.key"), []byte("lab-test-key\n"), 0600); err != nil {
		t.Fatal(err)
	}

	nodes, err := newTailnetNodes(map[string]TailnetConfig{
		"home": {},
		"work": {Hostname: "edge-work", AuthKey: "env:SNIXY_WORK_KEY"},
		"lab":  {AuthKey: "file:$CREDENTIALS_DIRECTORY/lab.key"},
	})
	if err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]struct{ hostname, authKey string }{
		"home": {"snixy-home", ""},
		"work": {"edge-work", "work-test-key"},
		"lab":  {"snixy-lab", "lab-test-key"},
	} {
		node := nodes[name]
		if node == nil {
			t.Fatalf("missing tailnet node %q", name)
		}

		if node.Hostname != want.hostname || node.Dir != filepath.Join(dir, "tailnets", name) {
			t.Errorf("tailnet %q has hostname %q and state directory %q", name, node.Hostname, node.Dir)
		}
		if node.AuthKey != want.authKey {
			t.Errorf("tailnet %q did not get its configured auth key", name)
		}
	}
}

func TestSnixyStateDir(t *testing.T) {
	home := t.TempDir()
	serviceState := t.TempDir()
	xdgState := t.TempDir()
	defaultState := filepath.Join(home, ".local", "state", "snixy")
	t.Setenv("HOME", home)

	for _, goos := range []string{"linux", "freebsd"} {
		for _, tc := range []struct {
			name, service, xdg, want string
		}{
			{"service directory takes precedence", serviceState, xdgState, serviceState},
			{"first service directory", serviceState + ":" + xdgState, "", serviceState},
			{"XDG override", "", xdgState, filepath.Join(xdgState, "snixy")},
			{"default", "", "", defaultState},
			{"relative XDG override", "", "relative/state", defaultState},
		} {
			t.Run(goos+"/"+tc.name, func(t *testing.T) {
				t.Setenv("STATE_DIRECTORY", tc.service)
				t.Setenv("XDG_STATE_HOME", tc.xdg)

				got, err := snixyStateDir(goos)
				if err != nil || got != tc.want {
					t.Errorf("snixyStateDir(%q) = %q, %v, want %q", goos, got, err, tc.want)
				}
			})
		}
	}
}

func TestNewTailnetNodesRejectSharedCredentials(t *testing.T) {
	t.Setenv("TS_AUTHKEY", "shared-test-key")

	if _, err := newTailnetNodes(map[string]TailnetConfig{"work": {}}); err == nil {
		t.Fatal("newTailnetNodes let a node use a shared auth key")
	}
}

func TestResolveInvalidAuthKey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	t.Setenv("SNIXY_EMPTY", "")
	if err := os.WriteFile(filepath.Join(dir, "empty.key"), []byte("\n"), 0600); err != nil {
		t.Fatal(err)
	}

	const rawKey = "tskey-auth-unreferenced-test-key"
	for _, tc := range []struct {
		name, reference, wantError string
	}{
		{"plaintext", rawKey, "auth_key must use env:NAME or file:PATH"},
		{"empty environment reference", "env:", "auth_key must use env:NAME or file:PATH"},
		{"empty environment variable", "env:SNIXY_EMPTY", "environment variable"},
		{"missing file path variable", "file:$SNIXY_EMPTY/lab.key", "file path variable"},
		{"missing file", "file:$CREDENTIALS_DIRECTORY/missing.key", "read auth key file"},
		{"empty file", "file:$CREDENTIALS_DIRECTORY/empty.key", "auth key file is empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := resolveAuthKey(tc.reference)
			if key != "" || err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("resolveAuthKey error = %v, want %q and no key", err, tc.wantError)
			}
			if strings.Contains(err.Error(), rawKey) {
				t.Error("resolveAuthKey included the raw auth key in its error")
			}
		})
	}
}
