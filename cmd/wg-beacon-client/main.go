package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os/signal"
	"syscall"
	"time"

	"wg-beacon/internal/beacon"
)

func main() {
	keygen := flag.Bool("keygen", false, "generate a fresh NaCl box keypair (hex) and exit")
	once := flag.Bool("once", false, "report public IP once and exit")
	flag.Parse()

	if *keygen {
		pub, priv, err := beacon.GenerateKeyPair()
		if err != nil {
			log.Fatalf("Key generation failed: %v", err)
		}
		fmt.Printf("public:  %s\nprivate: %s\n", pub, priv)
		return
	}

	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}

	app, err := NewApp(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize app: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *once {
		if err := app.Run(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}

	if err := app.Run(ctx); err != nil {
		log.Println(err)
	}

	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("shutting down")
			return
		case <-ticker.C:
			if err := app.Run(ctx); err != nil {
				log.Println(err)
			}
		}
	}
}
