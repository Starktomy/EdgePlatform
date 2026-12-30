// edge-proxy runs the authenticated proxy worker.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"edge.local/platform/apps/proxy/internal/worker"
	"golang.org/x/sys/unix"
)

func main() {
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	dir := flag.String("state", "", "private worker state directory")
	target := flag.String("allow-target", "", "one allowed literal 127.0.0.1:PORT destination")
	public := flag.Bool("public-egress", false, "allow verified public IPv4 and IPv6 destinations")
	flag.Parse()
	if flag.NArg() != 0 || (*public && *target != "") || (!*public && *target == "") {
		flag.Usage()
		os.Exit(2)
	}
	var w *worker.Worker
	var err error
	if *public {
		w, err = worker.OpenPublic(*dir)
	} else {
		w, err = worker.Open(*dir, *target)
	}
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
