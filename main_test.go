package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProxyRouting(t *testing.T) {
	handler := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, name)
		}
	}

	named := httptest.NewTLSServer(handler("named"))
	t.Cleanup(named.Close)
	fallback := httptest.NewTLSServer(handler("fallback"))
	t.Cleanup(fallback.Close)
	plain := httptest.NewServer(handler("plain"))
	t.Cleanup(plain.Close)

	const primary = "127.0.0.1:8443"
	const secondary = "127.0.0.1:9443"
	p, err := newProxy(Config{Routes: []Route{
		{Listen: primary, SNI: []string{"a.example.com", "B.Example.COM", `/(api|web)[0-9]+\.example\.com/`}, Dial: named.Listener.Addr().String()},
		{Listen: primary, Dial: fallback.Listener.Addr().String()},
		{Listen: secondary, SNI: []string{"a.example.com"}, Dial: fallback.Listener.Addr().String()},
		{Listen: secondary, SNI: []string{"*.EXAMPLE.com"}, Dial: named.Listener.Addr().String()},
		{Listen: secondary, SNI: []string{"shadow.example.com"}, Dial: fallback.Listener.Addr().String()},
		{Listen: secondary, Dial: plain.Listener.Addr().String()},
	}})
	if err != nil {
		t.Fatal(err)
	}

	addresses := make(map[string]string)
	p.ListenFunc = func(network, address string) (net.Listener, error) {
		ln, err := net.Listen(network, "127.0.0.1:0")
		if err == nil {
			addresses[address] = ln.Addr().String()
		}
		return ln, err
	}

	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	if addresses[primary] == "" || addresses[secondary] == "" {
		t.Fatalf("expected both listeners to start, got %v", addresses)
	}

	for _, tc := range []struct {
		name, listen, scheme, sni, want string
	}{
		{"first SNI name", primary, "https", "a.example.com", "named"},
		{"mixed-case client SNI", primary, "https", "A.Example.COM", "named"},
		{"mixed-case configured SNI", primary, "https", "b.example.com", "named"},
		{"regexp SNI substring", primary, "https", "pre-API1.example.com", "named"},
		{"unmatched SNI", primary, "https", "other.example.com", "fallback"},
		{"TLS without SNI", primary, "https", "", "fallback"},
		{"same SNI on another listener", secondary, "https", "a.example.com", "fallback"},
		{"wildcard SNI", secondary, "https", "Sub.Example.COM", "named"},
		{"wildcard before exact match", secondary, "https", "shadow.example.com", "named"},
		{"plain TCP fallback", secondary, "http", "", "plain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := named.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = tc.sni
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			resp, err := client.Get(tc.scheme + "://" + addresses[tc.listen])
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(body); got != tc.want {
				t.Errorf("backend = %q, want %q", got, tc.want)
			}
		})
	}
}
