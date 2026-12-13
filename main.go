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

	p, err := newProxy(config)
	if err != nil {
		log.Fatal(err)
	}
	defer p.Close()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	go func() {
		if err := p.Run(); err != nil {
			log.Fatal(err)
		}
	}()

	<-sig
}

var (
	Version string = "dev"
)
