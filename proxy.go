package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/inetaf/tcpproxy"
)

const clientHelloTimeout = 10 * time.Second

type sniRouter struct {
	targets  map[string]tcpproxy.Target
	fallback tcpproxy.Target
}

func newProxy(config Config) *tcpproxy.Proxy {
	routers := make(map[string]*sniRouter)

	for _, route := range config.Routes {
		router := routers[route.Listen]

		if router == nil {
			router = &sniRouter{targets: make(map[string]tcpproxy.Target)}
			routers[route.Listen] = router
		}
		if router.fallback != nil {
			continue
		}

		target := tcpproxy.To(route.Dial)

		if len(route.SNI) == 0 {
			router.fallback = target
			continue
		}

		for _, name := range route.SNI {
			if name := strings.ToLower(name); router.targets[name] == nil {
				router.targets[name] = target
			}
		}
	}

	p := new(tcpproxy.Proxy)

	for listen, router := range routers {
		if len(router.targets) == 0 {
			p.AddRoute(listen, router.fallback)
		} else {
			p.AddRoute(listen, router)
		}
	}

	return p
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
	if match := r.targets[strings.ToLower(name)]; name != "" && match != nil {
		target = match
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
