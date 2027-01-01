package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"zlmk-tunnel/internal/config"
	"zlmk-tunnel/internal/health"
	"zlmk-tunnel/internal/transport"
)

func main() {
	cfgPath := flag.String("c", "", "path to JSON config file")
	genMode := flag.String("gen", "", "print sample config ('iran' or 'foreign')")
	showVer := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVer {
		fmt.Printf("zlmk-tunnel v%s (pure-Go clean-room Zero-HoL tunnel core)\n", config.Version)
		return
	}
	if *genMode != "" {
		fmt.Println(config.Sample(*genMode))
		return
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "usage: zlmk-tunnel -c /etc/zlmk-tunnel/config.json | -gen iran|foreign | -version")
		os.Exit(1)
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stats := health.NewStats()

	health.StartPMTUMonitor(ctx, cfg.PMTUCheckPeer, stats)

	if err := transport.Run(ctx, cfg, stats); err != nil {
		log.Fatalf("engine exited with error: %v", err)
	}
}
