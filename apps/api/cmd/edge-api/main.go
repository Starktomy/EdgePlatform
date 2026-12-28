// Command edge-api runs the local dual-origin development stack.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	cdnapi "edge.local/platform/apps/api/internal/cdn"
	"edge.local/platform/apps/api/internal/commerce"
	"edge.local/platform/apps/api/internal/fleet"
	"edge.local/platform/apps/api/internal/httpapi"
	"edge.local/platform/apps/api/internal/identity"
	"edge.local/platform/apps/api/internal/metering"
	"edge.local/platform/apps/api/internal/provision"
	"edge.local/platform/apps/api/internal/routing"
	"edge.local/platform/apps/api/internal/subscription"
	"github.com/go-sql-driver/mysql"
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
	control := len(os.Args) == 3 && os.Args[1] == "control-dev"
	cdn := len(os.Args) == 3 && (os.Args[1] == "cdn-publish-dev" || os.Args[1] == "cdn-status-dev")
	if !control && !cdn && (len(os.Args) != 2 || os.Args[1] != "dev") {
		return errors.New("usage: edge-api dev (see tools/dev.sh)")
	}
	socket, name, dir := os.Getenv("TEST_DB_SOCKET"), os.Getenv("EDGE_DEV_DB"), os.Getenv("EDGE_DEV_DIR")
	if socket == "" || !regexp.MustCompile("^edge_dev_[a-f0-9]{16}$").MatchString(name) || !filepath.IsAbs(dir) {
		return errors.New("invalid development settings")
	}
	cfg := mysql.NewConfig()
	cfg.Net = "unix"
	cfg.Addr = socket
	cfg.DBName = name
	cfg.User = os.Getenv("EDGE_DEV_DB_USER")
	if cfg.User == "" {
		cfg.User = "root"
	}
	cfg.ParseTime = true
	cfg.Params = map[string]string{"time_zone": "'+00:00'"}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return err
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	db.SetMaxOpenConns(12)
	db.SetMaxIdleConns(4)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("test database: %w", err)
	}
	if cdn {
		return runCDNDev(ctx, db, os.Args[1], os.Args[2])
	}
	if control {
		return runControl(ctx, db, dir, os.Args[2])
	}
	endpointsRPC, err := controlEndpoints(ctx, dir)
	if err != nil {
		return err
	}
	log.Printf("Node endpoints %s", strings.Join(endpointsRPC, ","))
	log.Printf("Development database %s", name)
	mail, err := os.OpenFile(filepath.Join(dir, "mailbox.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer mail.Close()
	send := func(ctx context.Context, email, purpose, code string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return json.NewEncoder(mail).Encode(map[string]string{"email": email, "purpose": purpose, "code": code})
	}
	// Development uses fresh, independent keys per site and purpose.
	portal := identity.New(db, randomKey(), send)
	staff := identity.New(db, randomKey(), send)
	inventory := fleet.New(db)
	if err := inventory.SeedDevelopmentPool(ctx); err != nil {
		return err
	}
	shop := commerce.New(db)
	if err := shop.SeedCatalog(ctx); err != nil {
		return fmt.Errorf("seed catalog: %w", err)
	}
	if err := shop.SeedSandbox(ctx); err != nil {
		return fmt.Errorf("seed development payment method: %w", err)
	}
	secret, err := controlSecret()
	if err != nil {
		return err
	}
	cdnSites := cdnapi.NewWithSecret(db, nil, secret)
	subscriptionService, err := subscription.New(db, secret)
	if err != nil {
		return fmt.Errorf("create subscription service: %w", err)
	}
	provisionService, err := provision.New(db, secret)
	if err != nil {
		return fmt.Errorf("create proxy provisioning service: %w", err)
	}
	routingService, err := routing.New(db, secret)
	if err != nil {
		return fmt.Errorf("create routing service: %w", err)
	}
	password, err := os.ReadFile(filepath.Join(dir, "staff-password"))
	if err != nil {
		return err
	}
	if err := staff.CreateStaff(ctx, "finance@example.test", strings.TrimSpace(string(password))); err != nil {
		return fmt.Errorf("create local finance identity: %w", err)
	}
	machinePassword, err := os.ReadFile(filepath.Join(dir, "machine-password"))
	if err != nil {
		return err
	}
	if err := staff.CreateMachineOperator(ctx, "machine@example.test", strings.TrimSpace(string(machinePassword))); err != nil {
		return fmt.Errorf("create machine operator: %w", err)
	}
	if err := staff.CreateCDNOperator(ctx, "cdn@example.test", strings.TrimSpace(string(password))); err != nil {
		return fmt.Errorf("create CDN operator: %w", err)
	}
	if err := staff.CreateProxyOperator(ctx, "proxy@example.test", strings.TrimSpace(string(password))); err != nil {
		return fmt.Errorf("create proxy operator: %w", err)
	}
	for _, email := range []string{"network@example.test", "reviewer-one@example.test", "reviewer-two@example.test"} {
		if err := staff.CreateNetworkOperator(ctx, email, strings.TrimSpace(string(password))); err != nil {
			return fmt.Errorf("create network operator: %w", err)
		}
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		return err
	}
	port := func(env, fallback string) string {
		if p := os.Getenv(env); p != "" {
			return p
		}
		return fallback
	}
	endpoints := []struct {
		audience, host, port, dist string
		identity                   *identity.Service
	}{
		{httpapi.Customer, "localhost", port("EDGE_PORTAL_PORT", "28443"), "apps/portal/dist", portal},
		{httpapi.Staff, "127.0.0.1", port("EDGE_CONSOLE_PORT", "29443"), "apps/console/dist", staff},
	}
	var servers []*http.Server
	var origins []string
	failures := make(chan error, len(endpoints))
	for _, ep := range endpoints {
		if _, err := os.Stat(ep.dist + "/index.html"); err != nil {
			return err
		}
		listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", ep.port))
		if err != nil {
			return err
		}
		defer listener.Close()
		_, port, _ := net.SplitHostPort(listener.Addr().String())
		origin := "https://" + net.JoinHostPort(ep.host, port)
		origins = append(origins, origin)
		h, err := httpapi.New(httpapi.Config{
			Audience: ep.audience, Origin: origin, Static: os.DirFS(ep.dist),
			Identity: ep.identity, Commerce: shop, Key: randomKey(),
			SandboxCheckout: ep.audience == httpapi.Customer, Fleet: inventory, CDN: cdnSites,
			Subscription: subscriptionService, Provision: provisionService, Routing: routingService,
			Metering: metering.New(db), ControlEndpoints: endpointsRPC,
		})
		if err != nil {
			return err
		}
		srv := &http.Server{
			Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 20 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		}
		servers = append(servers, srv)
		go func() { failures <- srv.ServeTLS(listener, "", "") }()
	}
	go cdnSites.RunACME(ctx, 15*time.Second)
	go cdnSites.RunLeaseRenewals(ctx)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		runFulfillment(ctx, shop)
	}()
	log.Printf("Portal %s   Console %s   Local test files %s", origins[0], origins[1], dir)
	select {
	case <-ctx.Done():
	case err = <-failures:
	}
	stop()
	<-workerDone
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdown)
	}
	return err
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
