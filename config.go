package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/goccy/go-yaml"
)

type Route struct {
	Listen  string
	SNI     []string
	Dial    string
	Proxy   bool
	Tailnet string
}

type TailnetConfig struct {
	Hostname string
	AuthKey  string `yaml:"auth_key"`
}

type Config struct {
	Tailnets map[string]TailnetConfig
	Routes   []Route
}

func (c *Config) Load(filename string) error {
	b, err := os.ReadFile(filename)
	if err != nil {
		return err
	}

	if err = yaml.Unmarshal(b, c); err != nil {
		return err
	}

	type sniKey struct {
		listen string
		name   string
	}

	seen := make(map[sniKey]struct{})

	for _, route := range c.Routes {
		for _, name := range route.SNI {
			if _, ok := sniRegexp(name); !ok {
				name = strings.ToLower(name)
			}

			key := sniKey{listen: route.Listen, name: name}

			if _, ok := seen[key]; ok {
				return fmt.Errorf("duplicate SNI name %q on listener %q", name, route.Listen)
			}

			seen[key] = struct{}{}
		}
	}

	return nil
}
