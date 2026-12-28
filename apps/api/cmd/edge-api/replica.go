package main

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	cdnapi "edge.local/platform/apps/api/internal/cdn"
	"edge.local/platform/apps/api/internal/commerce"
	"edge.local/platform/apps/api/internal/dbwriter"
	"edge.local/platform/apps/api/internal/fleet"
	"edge.local/platform/apps/api/internal/httpapi"
	"edge.local/platform/apps/api/internal/identity"
	"edge.local/platform/apps/api/internal/metering"
	"edge.local/platform/apps/api/internal/privatefile"
	"edge.local/platform/apps/api/internal/provision"
	"edge.local/platform/apps/api/internal/routing"
	"edge.local/platform/apps/api/internal/subscription"
	"github.com/go-sql-driver/mysql"
)

// Each process owns all three listeners and its own connection pool. Public
// origins are stable across replicas and independent of local bind addresses.
type site struct {
	listener        net.Listener
	origin, dist    string
	cert            tls.Certificate
	trustedProxyIPs []netip.Addr
}
type replica struct {
	sites              [2]site
	control            net.Listener
	ca, server         tls.Certificate
	endpoints          []string
	controlKey, webKey []byte
	send               func(context.Context, string, string, string) error
	development        bool
	started            func()
	check              func(context.Context) error
}

func databasePool(cfg *mysql.Config, digest []byte) (*sql.DB, error) {
	cfg.ParseTime = true
	cfg.Params = map[string]string{"time_zone": "'+00:00'"}
	cfg.Timeout = 5 * time.Second
	cfg.ReadTimeout = 30 * time.Second
	cfg.WriteTimeout = 15 * time.Second
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	if digest != nil {
		connector = dbwriter.Connector{Connector: connector, Digest: digest}
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(24)
	db.SetMaxIdleConns(6)
	db.SetConnMaxLifetime(5 * time.Minute)
	db.SetConnMaxIdleTime(time.Minute)
	return db, nil
}

func openDatabase(ctx context.Context, cfg *mysql.Config) (*sql.DB, error) {
	db, err := databasePool(cfg, nil)
	if err != nil {
		return nil, err
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := db.PingContext(check); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect to MariaDB: %w", err)
	}
	return db, nil
}

func loadCertificate(certPath, keyPath string) (tls.Certificate, error) {
	cert, err := os.ReadFile(certPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := privatefile.Read(keyPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer clear(key)
	return tls.X509KeyPair(cert, key)
}

func webKeys(secret []byte, audience string) (identityKey, cursorKey []byte, err error) {
	if len(secret) < 32 {
		return nil, nil, errors.New("web secret must have at least 32 bytes")
	}
	keys, err := hkdf.Key(sha256.New, secret, nil, "edge-api/web/v1/"+audience, 64)
	if err != nil {
		return nil, nil, err
	}
	return keys[:32:32], keys[32:], nil
}

// Do not expose topology or the database error through load balancer probes.
// A process remains live during a database outage but must leave rotation.
func withHealth(ctx context.Context, origin string, check func(context.Context) error, next http.Handler) http.Handler {
	host := strings.TrimPrefix(origin, "https://")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/livez" && r.URL.Path != "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.TLS == nil || !strings.EqualFold(r.Host, host) {
			w.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/readyz" {
			call, cancel := context.WithTimeout(r.Context(), time.Second)
			defer cancel()
			if ctx.Err() != nil || check(call) != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	})
}

func (r *replica) serve(parent context.Context, db, bootstrap *sql.DB) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	owner := randomKey()[:16]
	ownerID := hex.EncodeToString(owner)
	rpc, err := newControlServer(db, r.ca, r.server, owner, r.endpoints, r.controlKey)
	if err != nil {
		return err
	}
	cdnSites := cdnapi.NewWithSecret(db, nil, r.controlKey)
	subscriptions, err := subscription.New(db, r.controlKey)
	if err != nil {
		return err
	}
	provisioner, err := provision.New(db, r.controlKey)
	if err != nil {
		return err
	}
	router, err := routing.New(db, r.controlKey)
	if err != nil {
		return err
	}
	shop := commerce.New(db)
	inventory := fleet.New(db)
	var servers [2]*http.Server
	for i, audience := range []string{httpapi.Customer, httpapi.Staff} {
		ep := r.sites[i]
		if st, err := os.Stat(filepath.Join(ep.dist, "index.html")); err != nil || !st.Mode().IsRegular() {
			return fmt.Errorf("missing %s frontend index.html", audience)
		}
		identityKey, cursorKey, err := webKeys(r.webKey, audience)
		if err != nil {
			return err
		}
		h, err := httpapi.New(httpapi.Config{
			Audience: audience, Origin: ep.origin, Static: os.DirFS(ep.dist), TrustedProxyIPs: ep.trustedProxyIPs,
			Identity: identity.New(db, identityKey, r.send), Commerce: shop, Key: cursorKey,
			SandboxCheckout: r.development && audience == httpapi.Customer,
			Fleet:           inventory, CDN: cdnSites, Subscription: subscriptions, Provision: provisioner,
			Routing: router, Metering: metering.New(db), ControlEndpoints: r.endpoints,
		})
		if err != nil {
			return err
		}
		if r.development {
			inner := h
			h = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("X-Edge-Dev-Owner", ownerID)
				inner.ServeHTTP(w, req)
			})
		}
		servers[i] = &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second,
			IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{ep.cert}, MinVersion: tls.VersionTLS12},
		}
	}
	// Validate all handlers before binding the initial cluster identity. A
	// misconfigured first replica must never pin a key in a new database.
	startup, stopCheck := context.WithTimeout(ctx, 10*time.Second)
	if !r.development {
		err = r.join(startup, bootstrap, db)
		_ = bootstrap.Close()
	}
	if err == nil {
		err = r.check(startup)
	}
	stopCheck()
	if err != nil {
		return err
	}
	for i, s := range servers {
		s.Handler = withHealth(ctx, r.sites[i].origin, r.check, s.Handler)
	}
	failures := make(chan error, 3)
	var workers sync.WaitGroup
	workers.Go(func() { runFulfillment(ctx, shop) })
	workers.Go(func() { cdnSites.RunACME(ctx, 15*time.Second) })
	workers.Go(func() { cdnSites.RunLeaseRenewals(ctx) })
	for i, s := range servers {
		go func() { failures <- s.ServeTLS(r.sites[i].listener, "", "") }()
	}
	go func() { failures <- rpc.Serve(r.control) }()
	log.Printf("EdgeAPI ready, control %s owner %s", r.control.Addr(), ownerID)
	if r.started != nil {
		r.started()
	}
	select {
	case <-ctx.Done():
	case err = <-failures:
		if err == nil {
			err = errors.New("unexpected listener exit")
		}
	}
	cancel()
	// Device streams are long-lived. Closing them immediately lets the peer
	// reconnect while accepted HTTPS requests and background jobs drain.
	drain, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	workers.Go(rpc.Stop)
	for _, s := range servers {
		workers.Go(func() {
			if s.Shutdown(drain) != nil {
				_ = s.Close()
			}
		})
	}
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-drain.Done():
		return errors.New("replica shutdown deadline exceeded")
	}
	return err
}
