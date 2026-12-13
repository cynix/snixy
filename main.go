package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	version := flag.Bool("version", false, "show version and exit")
	cf := flag.String("config", "/usr/local/etc/snixy.yaml", "config  file")
	flag.Parse()

	if *version {
		fmt.Println(Version)
		return
	}

	var config Config

	if err := config.Load(*cf); err != nil {
		log.Fatal(err)
	}

	if err := run(config); err != nil {
		log.Fatal(err)
	}
}

func run(config Config) error {
	nodes, err := newTailnetNodes(config.Tailnets)
	if err != nil {
		return err
	}

	dialers := make(map[string]dialContextFunc, len(nodes))

	for name, node := range nodes {
		dialers[name] = tailnetDialer(node)
	}

	p, err := newProxy(config, dialers)
	if err != nil {
		return err
	}

	for name, node := range nodes {
		if err := node.Start(); err != nil {
			return fmt.Errorf("start tailnet %q: %w", name, err)
		}
		defer node.Close()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)

	if err := p.Start(); err != nil {
		return err
	}
	defer p.Close()

	stopped := make(chan error, 1)
	go func() {
		stopped <- p.Wait()
	}()

	select {
	case err := <-stopped:
		return err
	case <-sig:
		return nil
	}
}

var (
	Version string = "dev"
)
