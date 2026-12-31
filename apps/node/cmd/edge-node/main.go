package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"edge.local/platform/apps/node/internal/agent"
	"edge.local/platform/apps/node/internal/security"
	"golang.org/x/sys/unix"
)

func command(ctx context.Context, args []string) error {
	if len(args) == 2 && args[0] == "security" {
		return security.Run(ctx, args[1])
	}
	if len(args) == 2 && args[0] == "launch" {
		return runLaunch(args[1])
	}
	if len(args) >= 1 && args[0] == "install" {
		return runInstall(ctx, args[1:])
	}
	const usage = "usage: edge-node enroll --endpoints host:port[,host:port] --ca FILE --token-file FILE --state DIR [--cdn-listen IP:PORT [--http3]] | edge-node run --state DIR [--proxy-state PROXY_DIR] [--cdn-state CDN_DIR] [--routing-state ROUTING_DIR | --access-state ACCESS_DIR] | edge-node renew --state DIR | edge-node trust --ca FILE --state DIR | edge-node machine-id --state DIR"
	if len(args) == 0 {
		return errors.New(usage)
	}
	flags := flag.NewFlagSet("edge-node", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("state", "", "private state directory")
	var targets, ca, token, proxy, cdn, routing, access string
	var cdnListen string
	var http3 bool
	if args[0] == "run" {
		flags.StringVar(&cdn, "cdn-state", "", "private edge-cdn worker directory")
		flags.StringVar(&proxy, "proxy-state", "", "private edge-proxy worker directory")
		flags.StringVar(&routing, "routing-state", "", "private edge-router worker directory")
		flags.StringVar(&access, "access-state", "", "private host-only edge-router worker directory")
	}
	if args[0] == "enroll" {
		flags.StringVar(&targets, "endpoints", "", "control endpoints")
		flags.StringVar(&ca, "ca", "", "CA certificate bundle")
		flags.StringVar(&token, "token-file", "", "one-time token file")
		flags.StringVar(&cdnListen, "cdn-listen", "", "check the CDN listener before enrollment")
		flags.BoolVar(&http3, "http3", false, "also check the CDN UDP port")
	}
	if args[0] == "trust" {
		flags.StringVar(&ca, "ca", "", "CA certificate bundle")
	}
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *dir == "" {
		return errors.New(usage)
	}
	var id string
	var err error
	switch args[0] {
	case "enroll":
		if targets == "" || ca == "" || token == "" || http3 && cdnListen == "" {
			return errors.New(usage)
		}
		if cdnListen != "" {
			if err = checkCDNListen(cdnListen, http3); err != nil {
				return err
			}
		}
		id, err = agent.Enroll(ctx, *dir, strings.Split(targets, ","), ca, token)
	case "renew":
		id, err = agent.Renew(ctx, *dir)
	case "trust":
		if ca == "" {
			return errors.New(usage)
		}
		err = agent.Trust(*dir, ca)
	case "machine-id":
		id, err = agent.MachineID(*dir)
	case "run":
		if access != "" {
			if routing != "" {
				return errors.New(usage)
			}
			return agent.RunWithAccess(ctx, *dir, proxy, cdn, access)
		}
		return agent.RunWithModules(ctx, *dir, proxy, cdn, routing)
	default:
		return errors.New(usage)
	}
	if err == nil && id != "" {
		fmt.Println(id)
	}
	return err
}

func main() {
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := command(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "edge-node:", err)
		os.Exit(1)
	}
}
