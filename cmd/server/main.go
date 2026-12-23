package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"

	"holoflux/server"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:443", "listen address (host:port)")
	psk := flag.String("psk", "", "pre-shared key (64 hex chars). If empty, generates one.")
	flag.Parse()

	// Generate PSK if not provided
	pskHex := *psk
	if pskHex == "" {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			log.Fatalf("failed to generate PSK: %v", err)
		}
		pskHex = hex.EncodeToString(key)
		fmt.Fprintf(os.Stderr, "[!] Generated PSK: %s\n", pskHex)
		fmt.Fprintf(os.Stderr, "[!] Use this PSK when building the implant:\n")
		fmt.Fprintf(os.Stderr, "    go build -ldflags \"-X main.ServerAddr=https://<YOUR_IP>:%s\"\n", "443")
	}

	srv, err := server.New(*listen, pskHex)
	if err != nil {
		log.Fatalf("server init: %v", err)
	}

	if err := srv.Start(); err != nil {
		log.Fatalf("server: %v", err)
	}
}
