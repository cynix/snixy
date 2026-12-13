package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/inetaf/tcpproxy"
)

const clientHelloTimeout = 10 * time.Second

type sniRoute struct {
	match  *regexp.Regexp
	target tcpproxy.Target
}

type sniRouter struct {
	routes   []sniRoute
	fallback tcpproxy.Target
}

type dialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

func newProxy(config Config, tailnetDialers map[string]dialContextFunc) (*tcpproxy.Proxy, error) {
	routers := make(map[string]*sniRouter)

	for _, route := range config.Routes {
		router := routers[route.Listen]

		if router == nil {
			router = new(sniRouter)
			routers[route.Listen] = router
		}

		target := tcpproxy.To(route.Dial)
		if route.Proxy {
			target.ProxyProtocolVersion = 1
		}

		if route.Tailnet != "" {
			dial := tailnetDialers[route.Tailnet]

			if dial == nil {
				return nil, fmt.Errorf("unknown tailnet %q for route to %q", route.Tailnet, route.Dial)
			}

			target.DialContext = dial
		}

		if len(route.SNI) == 0 {
			if router.fallback == nil {
				router.fallback = target
			}
			continue
		}

		for _, pattern := range route.SNI {
			match, err := compileSNIPattern(pattern)
			if err != nil {
				return nil, fmt.Errorf("invalid SNI pattern %q on listener %q: %w", pattern, route.Listen, err)
			}

			if router.fallback == nil {
				router.routes = append(router.routes, sniRoute{match: match, target: target})
			}
		}
	}

	p := new(tcpproxy.Proxy)

	for listen, router := range routers {
		if len(router.routes) == 0 {
			p.AddRoute(listen, router.fallback)
		} else {
			p.AddRoute(listen, router)
		}
	}

	return p, nil
}

func sniRegexp(pattern string) (string, bool) {
	if len(pattern) >= 2 && pattern[0] == '/' && pattern[len(pattern)-1] == '/' {
		return pattern[1 : len(pattern)-1], true
	}

	return "", false
}

func compileSNIPattern(pattern string) (*regexp.Regexp, error) {
	if expr, ok := sniRegexp(pattern); ok {
		return regexp.Compile(expr)
	}

	name := strings.ToLower(pattern)
	labels := strings.Split(name, ".")

	if !slices.Contains(labels, "*") {
		return regexp.Compile("^" + regexp.QuoteMeta(name) + "$")
	}

	for i, label := range labels {
		switch label {
		case "*":
			labels[i] = `[^.]+`
		case "":
			return nil, errors.New("wildcard pattern has an empty DNS label")
		default:
			labels[i] = regexp.QuoteMeta(label)
		}
	}

	return regexp.Compile("^" + strings.Join(labels, `\.`) + "$")
}

func (r *sniRouter) HandleConn(conn net.Conn) {
	if err := conn.SetReadDeadline(time.Now().Add(clientHelloTimeout)); err != nil {
		conn.Close()
		return
	}

	br := bufio.NewReader(conn)
	var read bytes.Buffer

	name, err := sniffClientHello(conn, br, &read)
	if errors.Is(err, os.ErrDeadlineExceeded) && read.Len()+br.Buffered() > 0 {
		conn.Close()
		return
	}

	target := r.fallback

	if name := strings.ToLower(name); name != "" {
		for _, route := range r.routes {
			if route.match.MatchString(name) {
				target = route.target
				break
			}
		}
	}

	if target == nil {
		log.Printf("snixy: no routes matched conn %v/%v; closing", conn.RemoteAddr(), conn.LocalAddr())
		conn.Close()
		return
	}

	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		conn.Close()
		return
	}

	buffered, _ := br.Peek(br.Buffered())
	if read.Len()+len(buffered) > 0 {
		conn = &tcpproxy.Conn{Conn: conn, HostName: name, Peeked: append(read.Bytes(), buffered...)}
	}

	target.HandleConn(conn)
}

func sniffClientHello(conn net.Conn, br *bufio.Reader, read *bytes.Buffer) (string, error) {
	for i, want := range [...]byte{0x16, 0x03} {
		prefix, err := br.Peek(i + 1)
		if err != nil || prefix[i] != want {
			return "", err
		}
	}

	prefix, err := br.Peek(3)
	if err != nil || prefix[2] > 3 {
		return "", err
	}

	const recordHeaderLen = 5
	const maxRecordSize = 1 << 14

	prefix, err = br.Peek(recordHeaderLen - 1)
	if err != nil || prefix[3] > maxRecordSize>>8 {
		return "", err
	}

	header, err := br.Peek(recordHeaderLen)
	if err != nil {
		return "", err
	}

	if size := binary.BigEndian.Uint16(header[3:]); size == 0 || size > maxRecordSize {
		return "", nil
	}

	prefix, err = br.Peek(recordHeaderLen + 1)
	if err != nil || prefix[recordHeaderLen] != 1 {
		return "", err
	}

	var name string
	err = tls.Server(clientHelloConn{Conn: conn, reader: io.TeeReader(br, read)}, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			name = hello.ServerName
			// Stop after parsing the ClientHello
			return nil, io.EOF
		},
	}).Handshake()

	return name, err
}

type clientHelloConn struct {
	net.Conn
	reader io.Reader
}

func (c clientHelloConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (clientHelloConn) Write([]byte) (int, error) {
	return 0, io.EOF
}
