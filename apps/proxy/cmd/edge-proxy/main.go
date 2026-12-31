// edge-proxy runs the authenticated proxy worker.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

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
	for attempt := 0; ; attempt++ {
		if closeErr := w.Shutdown(); closeErr == nil {
			break
		} else if attempt == 3 {
			log.Fatal("cannot persist final proxy usage: ", closeErr)
		}
		log.Print("retrying final proxy usage persistence")
		time.Sleep(time.Second << attempt)
	}
	if err != nil {
		log.Fatal(err)
	}
}
