package main

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

type connTarget func(net.Conn)

func (target connTarget) HandleConn(conn net.Conn) { target(conn) }

func TestClientHelloDeadline(t *testing.T) {
	for _, tc := range []struct {
		name         string
		prefix       string
		later        string
		noFallback   bool
		wantFallback bool
		wantWait     time.Duration
	}{
		{name: "silent client uses fallback", wantFallback: true, wantWait: 10 * time.Second},
		{name: "silent client without fallback closes", noFallback: true, wantWait: 10 * time.Second},
		{name: "non-TLS byte uses fallback immediately", prefix: "G", wantFallback: true},
		{name: "non-TLS prefix uses fallback as soon as known", prefix: "\x16", later: "\x02", wantFallback: true, wantWait: 6 * time.Second},
		{name: "invalid record size uses fallback immediately", prefix: "\x16\x03\x01\xff", wantFallback: true},
		{name: "other handshake type uses fallback immediately", prefix: "\x16\x03\x01\x00\x10\x02", wantFallback: true},
		{name: "partial record header closes", prefix: "\x16", wantWait: 10 * time.Second},
		{name: "partial record payload closes", prefix: "\x16\x03\x01\x00\x10\x01", wantWait: 10 * time.Second},
		{name: "incomplete fragmented ClientHello closes", prefix: "\x16\x03\x01\x00\x01\x01", wantWait: 10 * time.Second},
		{name: "additional bytes do not extend the deadline", prefix: "\x16", later: "\x03", wantWait: 10 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := net.Pipe()
				defer client.Close()

				var router sniRouter

				if !tc.noFallback {
					router.fallback = connTarget(func(conn net.Conn) {
						defer conn.Close()

						want := tc.prefix + tc.later
						got := make([]byte, len(want))

						if _, err := io.ReadFull(conn, got); err != nil || string(got) != want {
							t.Errorf("fallback read %q, %v, want %q", got, err, want)
							return
						}

						if _, err := io.WriteString(conn, "!"); err != nil {
							t.Errorf("fallback greeting: %v", err)
							return
						}

						var data [1]byte
						if _, err := io.ReadFull(conn, data[:]); err != nil || data[0] != 'x' {
							t.Errorf("fallback read after deadline: %q, %v", data, err)
						}
					})
				}

				started := time.Now()
				go router.HandleConn(server)

				if tc.prefix != "" {
					if _, err := io.WriteString(client, tc.prefix); err != nil {
						t.Fatal(err)
					}
				}

				if tc.later != "" {
					time.Sleep(6 * time.Second)
					if _, err := io.WriteString(client, tc.later); err != nil {
						t.Fatal(err)
					}
				}

				var greeting [1]byte
				_, err := io.ReadFull(client, greeting[:])

				if elapsed := time.Since(started); elapsed != tc.wantWait {
					t.Errorf("routing took %v, want %v", elapsed, tc.wantWait)
				}

				if !tc.wantFallback {
					if err != io.EOF {
						t.Errorf("client read %q, %v, want EOF", greeting, err)
					}
					return
				}

				if err != nil || greeting[0] != '!' {
					t.Fatalf("client read %q, %v, want fallback greeting", greeting, err)
				}

				time.Sleep(time.Until(started.Add(11 * time.Second)))
				if _, err := io.WriteString(client, "x"); err != nil {
					t.Errorf("client write after deadline: %v", err)
				}
			})
		})
	}
}

func TestSNIWildcard(t *testing.T) {
	match, err := compileSNIPattern("www.*.example.com")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		want bool
	}{
		{"www.one.example.com", true},
		{"www.one.two.example.com", false},
		{"www..example.com", false},
		{"other.www.one.example.com", false},
	} {
		if got := match.MatchString(tc.name); got != tc.want {
			t.Errorf("match for %q = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestProxyInvalidSNIPattern(t *testing.T) {
	for _, pattern := range []string{`/[/`, "*..example.com"} {
		t.Run(pattern, func(t *testing.T) {
			_, err := newProxy(Config{Routes: []Route{
				{Listen: ":8443", Dial: "fallback:443"},
				{Listen: ":8443", SNI: []string{pattern}, Dial: "named:443"},
			}}, nil)
			if err == nil {
				t.Errorf("newProxy accepted invalid SNI pattern %q", pattern)
			}
		})
	}
}

func TestProxyUnknownTailnet(t *testing.T) {
	_, err := newProxy(Config{Routes: []Route{
		{Listen: ":8443", Dial: "caddy:443", Tailnet: "missing"},
	}}, nil)
	if err == nil {
		t.Fatal("newProxy accepted a route referencing an unknown tailnet")
	}
}
