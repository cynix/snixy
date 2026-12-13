package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"tailscale.com/tsnet"
)

var tailnetNamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,55}[a-z0-9])?$`)

func newTailnetNodes(config map[string]TailnetConfig) (map[string]*tsnet.Server, error) {
	if len(config) == 0 {
		return nil, nil
	}

	stateDir, err := snixyStateDir(runtime.GOOS)
	if err != nil {
		return nil, fmt.Errorf("locate tailnet state directory: %w", err)
	}

	nodes := make(map[string]*tsnet.Server, len(config))

	for name, settings := range config {
		if !tailnetNamePattern.MatchString(name) {
			return nil, fmt.Errorf("invalid tailnet name %q: use a lowercase DNS label of up to 57 characters", name)
		}

		authKey, err := resolveAuthKey(settings.AuthKey)
		if err != nil {
			return nil, fmt.Errorf("tailnet %q: %w", name, err)
		}

		if authKey == "" && (os.Getenv("TS_AUTHKEY") != "" || os.Getenv("TS_AUTH_KEY") != "" || os.Getenv("TS_CLIENT_SECRET") != "") {
			return nil, fmt.Errorf("tailnet %q: set auth_key or unset shared Tailscale credentials for interactive enrollment", name)
		}

		nodes[name] = &tsnet.Server{
			Hostname: cmp.Or(settings.Hostname, "snixy-"+name),
			Dir:      filepath.Join(stateDir, "tailnets", name),
			AuthKey:  authKey,
			UserLogf: func(format string, args ...any) {
				log.Printf("tailnet %q: %s", name, fmt.Sprintf(format, args...))
			},
		}
	}

	return nodes, nil
}

func snixyStateDir(goos string) (string, error) {
	if dir, _, _ := strings.Cut(os.Getenv("STATE_DIRECTORY"), ":"); filepath.IsAbs(dir) {
		return dir, nil
	}

	if goos != "linux" && goos != "freebsd" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}

		return filepath.Join(dir, "snixy"), nil
	}

	if dir := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "snixy"), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}

	return filepath.Join(home, ".local", "state", "snixy"), nil
}

func resolveAuthKey(reference string) (string, error) {
	if reference == "" {
		return "", nil
	}

	scheme, value, _ := strings.Cut(reference, ":")
	if value == "" || (scheme != "env" && scheme != "file") {
		return "", errors.New("auth_key must use env:NAME or file:PATH")
	}

	if scheme == "env" {
		if key := strings.TrimSpace(os.Getenv(value)); key != "" {
			return key, nil
		}
		return "", fmt.Errorf("auth key environment variable %q is unset or empty", value)
	}

	var missing string
	path := os.Expand(value, func(name string) string {
		value := os.Getenv(name)
		if value == "" && missing == "" {
			missing = name
		}
		return value
	})

	if missing != "" {
		return "", fmt.Errorf("auth key file path variable %q is unset or empty", missing)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read auth key file: %w", err)
	}

	key := strings.TrimSpace(string(data))
	if key == "" {
		return "", errors.New("auth key file is empty")
	}

	return key, nil
}

type tailnetNode interface {
	Dial(ctx context.Context, network, address string) (net.Conn, error)
	TailscaleIPs() (netip.Addr, netip.Addr)
}

func tailnetDialer(node tailnetNode) dialContextFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := node.Dial(ctx, network, address)
		if err != nil {
			return nil, err
		}

		// tsnet can use the host network for destinations outside the tailnet.
		if addr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
			ip := addr.AddrPort().Addr().Unmap()
			v4, v6 := node.TailscaleIPs()

			if ip.IsValid() && (ip == v4 || ip == v6) {
				return conn, nil
			}
		}

		conn.Close()
		return nil, fmt.Errorf("connection to %q did not use the embedded tailnet", address)
	}
}
