package main

import (
	"context"
	"fmt"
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
	const tailnetBackend = "caddy.invalid:443"

	dialBackend := func(addr string) dialContextFunc {
		return func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != tailnetBackend {
				return nil, fmt.Errorf("unexpected tailnet destination %q", address)
			}

			var dialer net.Dialer
			return dialer.DialContext(ctx, network, addr)
		}
	}

	p, err := newProxy(Config{Routes: []Route{
		{Listen: primary, SNI: []string{"a.example.com", "B.Example.COM", `/(api|web)[0-9]+\.example\.com/`}, Dial: named.Listener.Addr().String()},
		{Listen: primary, SNI: []string{"home.example.com"}, Dial: tailnetBackend, Tailnet: "home"},
		{Listen: primary, SNI: []string{"work.example.com"}, Dial: tailnetBackend, Tailnet: "work"},
		{Listen: primary, Dial: fallback.Listener.Addr().String()},
		{Listen: secondary, SNI: []string{"a.example.com"}, Dial: fallback.Listener.Addr().String()},
		{Listen: secondary, SNI: []string{"*.EXAMPLE.com"}, Dial: named.Listener.Addr().String()},
		{Listen: secondary, SNI: []string{"shadow.example.com"}, Dial: fallback.Listener.Addr().String()},
		{Listen: secondary, Dial: plain.Listener.Addr().String()},
	}}, map[string]dialContextFunc{
		"home": dialBackend(named.Listener.Addr().String()),
		"work": dialBackend(fallback.Listener.Addr().String()),
	})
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
		{"home tailnet", primary, "https", "home.example.com", "named"},
		{"work tailnet", primary, "https", "work.example.com", "fallback"},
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

func TestProxyProtocol(t *testing.T) {
	backend, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	const listen = "127.0.0.1:0"
	const tailnetBackend = "caddy.invalid:443"
	dialTailnet := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != tailnetBackend {
			return nil, fmt.Errorf("unexpected tailnet dial to %s %s", network, address)
		}

		var dialer net.Dialer
		return dialer.DialContext(ctx, network, backend.Addr().String())
	}

	p, err := newProxy(Config{Routes: []Route{
		{Listen: listen, SNI: []string{"example.com"}, Dial: backend.Addr().String()},
		{Listen: listen, Dial: tailnetBackend, Proxy: true, Tailnet: "work"},
	}}, map[string]dialContextFunc{"work": dialTailnet})
	if err != nil {
		t.Fatal(err)
	}

	var addr string
	p.ListenFunc = func(network, address string) (net.Listener, error) {
		ln, err := net.Listen(network, address)
		if err == nil {
			addr = ln.Addr().String()
		}
		return ln, err
	}

	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	client, err := net.DialTimeout("tcp4", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	const payload = "GET / HTTP/1.0\r\n\r\n"
	if _, err := io.WriteString(client, payload); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	if err := backend.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}

	conn, err := backend.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if err := conn.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}

	src := client.LocalAddr().(*net.TCPAddr)
	dst := client.RemoteAddr().(*net.TCPAddr)
	want := fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n%s", src.IP, dst.IP, src.Port, dst.Port, payload)
	got := make([]byte, len(want))

	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("backend received %q, want %q", got, want)
	}
}
