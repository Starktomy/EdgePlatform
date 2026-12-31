package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"edge.local/platform/apps/node/internal/routing"
	"golang.org/x/sys/unix"
)

func main() {
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	state := flag.String("state", "", "private router worker state directory")
	hostOnly := flag.Bool("host-only", false, "only host addresses and business access, never BGP")
	birdConfig := flag.String("bird-config", "/etc/bird/edge.conf", "managed BIRD configuration path")
	site := flag.String("bird-site", "", "local BIRD policy and underlay declarations")
	birdSocket := flag.String("bird-socket", "/run/bird/bird.ctl", "BIRD control socket")
	birdBinary := flag.String("bird", "bird", "BIRD validation binary")
	birdClient := flag.String("birdc", "birdc", "BIRD control client")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	worker, err := routing.Open(*state, routing.BIRDSpeaker{
		HostOnly: *hostOnly,
		Binary:   *birdBinary, Client: *birdClient, ConfigPath: *birdConfig, SitePath: *site, Socket: *birdSocket,
	}, routing.KernelWireGuard{})
	if err != nil {
		log.Fatal(err)
	}
	if err = worker.RestoreLinks(); err != nil {
		log.Print("router recovery pending")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err = worker.Serve(ctx); err != nil {
		log.Fatal(err)
	}
}
