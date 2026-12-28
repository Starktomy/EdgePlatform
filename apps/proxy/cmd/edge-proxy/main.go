// edge-proxy runs the development-only, loopback forward worker.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"edge.local/platform/apps/proxy/internal/worker"
)

func main() {
	dir := flag.String("state", "", "private worker state directory")
	target := flag.String("allow-target", "", "one allowed literal 127.0.0.1:PORT destination")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	w, err := worker.Open(*dir, *target)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = w.Serve(ctx)
	w.Close()
	if err != nil {
		log.Fatal(err)
	}
}
