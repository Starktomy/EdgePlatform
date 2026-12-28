// Command edge-api runs a complete EdgePlatform control plane replica.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"edge.local/platform/apps/api/internal/commerce"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func randomKey() []byte {
	key := make([]byte, 32)
	rand.Read(key)
	return key
}

func controlSecret() ([]byte, error) {
	// API and stream owners must agree on the key used to open persisted
	// plans. Only the dev stack launcher may generate a disposable value.
	value := strings.TrimSpace(os.Getenv("EDGE_CONTROL_SECRET"))
	legacy := strings.TrimSpace(os.Getenv("EDGE_SUBSCRIPTION_SECRET"))
	if value != "" && legacy != "" && value != legacy {
		return nil, errors.New("EDGE_CONTROL_SECRET conflicts with EDGE_SUBSCRIPTION_SECRET")
	}
	if value == "" {
		value = legacy
	}
	if value == "" {
		return nil, errors.New("EDGE_CONTROL_SECRET is required")
	}
	key, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(key) < 32 {
		return nil, errors.New("EDGE_CONTROL_SECRET must be unpadded base64url of at least 32 bytes")
	}
	return key, nil
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) < 2 {
		return errors.New("usage: edge-api serve | migrate | backup | restore | create-staff --config FILE")
	}
	switch os.Args[1] {
	case "dev", "dev-ha", "replica-dev", "cdn-status-dev", "cdn-publish-dev":
		return runDevelopment(ctx, os.Args[1:])
	case "serve", "migrate", "backup", "restore", "create-staff":
		return runServiceCommand(ctx, os.Args[1], os.Args[2:])
	default:
		return errors.New("unknown command (expected serve, migrate, backup, restore or create-staff)")
	}
}

// Process committed payments independently of browser sessions. An empty queue
// is polled at a low rate. A failed database operation must not cause a spin.
func runFulfillment(ctx context.Context, shop *commerce.Service) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		call, cancel := context.WithTimeout(ctx, 15*time.Second)
		found, err := shop.FulfillNext(call)
		cancel()
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			log.Printf("Fulfillment attempt failed (%T), will retry", err)
			timer.Reset(time.Second)
		case found:
			timer.Reset(0)
		default:
			timer.Reset(250 * time.Millisecond)
		}
	}
}
