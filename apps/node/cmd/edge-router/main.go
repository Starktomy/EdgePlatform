package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"edge.local/platform/apps/node/internal/routing"
)

func main() {
	state := flag.String("state", "", "private router worker state directory")
	birdConfig := flag.String("bird-config", "/etc/bird/edge.conf", "managed BIRD configuration path")
	birdSocket := flag.String("bird-socket", "/run/bird/bird.ctl", "BIRD control socket")
	birdBinary := flag.String("bird", "bird", "BIRD validation binary")
	birdClient := flag.String("birdc", "birdc", "BIRD control client")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	worker, err := routing.Open(*state, routing.BIRDSpeaker{
		Binary: *birdBinary, Client: *birdClient, ConfigPath: *birdConfig, Socket: *birdSocket,
	}, routing.KernelWireGuard{})
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err = worker.Serve(ctx); err != nil {
		log.Fatal(err)
	}
}
