package worker

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestTunnelIdleClockFollowsEitherDirection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, proxy := net.Pipe()
		up, origin := net.Pipe()
		defer client.Close()
		defer origin.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := &connection{client: proxy, upstream: up, ctx: ctx, cancel: cancel}
		done := make(chan struct{})
		go func() { defer close(done); relayTunnel(c, proxy, up, proxy, time.Minute) }()
		synctest.Wait()
		for i := 0; i < 8; i++ {
			time.Sleep(35 * time.Second)
			sender, receiver := origin, client
			if i >= 4 {
				sender, receiver = client, origin
			}
			go func() { _, _ = sender.Write([]byte("x")) }()
			buf := make([]byte, 1)
			if _, err := receiver.Read(buf); err != nil || buf[0] != 'x' {
				t.Fatalf("active tunnel closed on step %d: %v", i, err)
			}
			synctest.Wait()
		}
		time.Sleep(61 * time.Second)
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("idle tunnel still open")
		}
	})
}
