package core

import (
	"fmt"
	"sync"
)

// Transport interface is defined in plugin.go.
// This file provides the transport registry and auto-selection logic.

var (
	transportMu sync.Mutex
	transports  []Transport
)

func RegisterTransport(t Transport) {
	transportMu.Lock()
	defer transportMu.Unlock()
	transports = append(transports, t)
}

// SelectTransport picks the best available transport based on stealth score.
// Tries each registered transport in stealth-descending order.
func SelectTransport(server string) (Transport, error) {
	transportMu.Lock()
	defer transportMu.Unlock()

	if len(transports) == 0 {
		return nil, fmt.Errorf("no transports registered")
	}

	// Sort by stealth (highest first)
	sorted := make([]Transport, len(transports))
	copy(sorted, transports)
	for i := 0; i < len(sorted)-1; i++ {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[j].Stealth() > sorted[i].Stealth() {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}

	// Try connecting in stealth order
	for _, t := range sorted {
		if err := t.Connect(server); err == nil {
			return t, nil
		}
	}

	return nil, fmt.Errorf("all transports failed to connect to %s", server)
}

// FallbackTransport tries all transports until one works.
// Used when primary transport dies.
func FallbackTransport(server string, exclude string) (Transport, error) {
	transportMu.Lock()
	defer transportMu.Unlock()

	for _, t := range transports {
		if t.Name() == exclude {
			continue
		}
		if err := t.Connect(server); err == nil {
			return t, nil
		}
	}
	return nil, fmt.Errorf("no fallback transport available")
}
