package main

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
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
	"edge.local/platform/apps/api/internal/challengemail"
	"edge.local/platform/apps/api/internal/commerce"
	"edge.local/platform/apps/api/internal/dbwriter"
	"edge.local/platform/apps/api/internal/fleet"
	"edge.local/platform/apps/api/internal/httpapi"
	"edge.local/platform/apps/api/internal/identity"
	"edge.local/platform/apps/api/internal/metering"
	"edge.local/platform/apps/api/internal/platformsettings"
	"edge.local/platform/apps/api/internal/privatefile"
	"edge.local/platform/apps/api/internal/provision"
	"edge.local/platform/apps/api/internal/routing"
	"edge.local/platform/apps/api/internal/subscription"
	"edge.local/platform/apps/api/internal/support"
	"edge.local/platform/apps/api/internal/tenancy"
	"github.com/go-sql-driver/mysql"
)

// Each process owns all three listeners and its own connection pool. Public
// origins are stable across replicas and independent of local bind addresses.
type site struct {
	listener        net.Listener
	origin, dist    string
	cert            tls.Certificate
	tls             bool
	trustedProxyIPs []netip.Addr
}
type replica struct {
	managed            *managedControl
	clusterID          []byte
	sites              [2]site
	control            net.Listener
	ca, server         tls.Certificate
	trustedCAs         *x509.CertPool
	caTrustDigest      [32]byte
	activeKeys         keyState
	keyFiles           keyFiles
	replicaID          []byte
	keys               *loadedKeySet
	keyRefresh         func(context.Context, keyState) error
	endpoints          []string
	installer          string
	controlKey, webKey []byte
	send               func(context.Context, string, string, string) error
	development        bool
	started            func()
	check              func(context.Context) error
	keyMu              sync.RWMutex
	keyStale           bool
	mail               *challengemail.Dispatcher
}

var errKeyRotation = errors.New("platform key rotation requested")

func (r *replica) setKeyStale(stale bool) {
	r.keyMu.Lock()
	r.keyStale = stale
	r.keyMu.Unlock()
}

func (r *replica) currentKeyError() error {
	r.keyMu.RLock()
	stale := r.keyStale
	r.keyMu.RUnlock()
	if stale {
		return errors.New("platform key state unavailable or update pending")
	}
	return nil
}

func databasePool(cfg *mysql.Config, digest []byte) (*sql.DB, error) {
	cfg.ParseTime = true
	cfg.Params = map[string]string{"time_zone": "'+00:00'"}
	cfg.Timeout = 5 * time.Second
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = 30 * time.Second
	}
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
		lower := strings.ToLower(err.Error())
		switch {
		case strings.Contains(lower, "certificate") || strings.Contains(lower, "tls") || strings.Contains(lower, "x509") || strings.Contains(lower, "handshake"):
			return nil, fmt.Errorf("connect to MariaDB: %w（若连接未配置 TLS 的本地 1Panel MariaDB，请在 .env 设置 EDGE_DB_TLS=local-plain；若使用私有 CA，请配置 db-ca.pem）", err)
		case strings.Contains(lower, "no such host") || strings.Contains(lower, "connection refused") || strings.Contains(lower, "i/o timeout"):
			return nil, fmt.Errorf("connect to MariaDB: %w（请检查 EDGE_DB_NETWORK、EDGE_DB_HOST 和 EDGE_DB_PORT 是否与 MariaDB 容器一致）", err)
		default:
			return nil, fmt.Errorf("connect to MariaDB: %w", err)
		}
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
func withHealth(ctx context.Context, origin string, production bool, check func(context.Context) error, next http.Handler) http.Handler {
	return withHealthMode(ctx, origin, production, true, nil, check, next)
}

func withHealthMode(ctx context.Context, origin string, production, tlsEnabled bool, trustedProxyIPs []netip.Addr, check func(context.Context) error, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		validOrigin := httpapi.RequestOrigin(r, origin, tlsEnabled, trustedProxyIPs) != ""
		if production && origin != "" && validOrigin {
			// Limit the initial policy to this exact host. Sibling services
			// and customer domains have independent TLS lifecycles.
			w.Header().Set("Strict-Transport-Security", "max-age=86400")
		}
		if r.URL.Path != "/livez" && r.URL.Path != "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if !validOrigin {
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

func (r *replica) monitorKeys(ctx context.Context, db *sql.DB, rotate chan<- struct{}) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var lastHeartbeat time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			call, cancel := context.WithTimeout(ctx, 2*time.Second)
			state, err := readKeyState(call, db)
			if err != nil {
				r.setKeyStale(true)
				cancel()
				continue
			}
			if matchErr := stateMatchesKeySet(state, r.keys, r.caTrustDigest); matchErr != nil {
				if r.keyRefresh != nil && r.keyRefresh(call, state) == nil {
					r.setKeyStale(false)
					select {
					case rotate <- struct{}{}:
					default:
					}
					cancel()
					return
				}
				r.setKeyStale(true)
			} else {
				r.setKeyStale(false)
			}
			if lastHeartbeat.IsZero() || now.Sub(lastHeartbeat) >= time.Second {
				observations, observationErr := buildKeyObservation(r.keyFiles, state, r.replicaID, now)
				if observationErr == nil {
					observationErr = writeKeyObservation(call, db, r.replicaID, observations)
				}
				if observationErr != nil {
					r.setKeyStale(true)
				}
				lastHeartbeat = now
			}
			cancel()
		}
	}
}

type replicaServices struct {
	cdn           *cdnapi.Service
	subscriptions *subscription.Service
	provision     *provision.Service
	routing       *routing.Service
	shop          *commerce.Service
	inventory     *fleet.Service
	support       *support.Service
	tenancy       *tenancy.Service
	settings      *platformsettings.Service
}

func (r *replica) buildServices(db *sql.DB) (*replicaServices, error) {
	subscriptions, err := subscription.New(db, r.controlKey)
	if err != nil {
		return nil, err
	}
	provisioner, err := provision.New(db, r.controlKey)
	if err != nil {
		return nil, err
	}
	router, err := routing.New(db, r.controlKey)
	if err != nil {
		return nil, err
	}
	var applyMail func(challengemail.Config, string) error
	if r.mail != nil {
		applyMail = r.mail.Set
	}
	settings, err := platformsettings.New(db, r.controlKey, applyMail)
	if err != nil {
		return nil, err
	}
	return &replicaServices{
		cdn: cdnapi.NewWithSecret(db, nil, r.controlKey), subscriptions: subscriptions,
		provision: provisioner, routing: router, shop: commerce.New(db), inventory: fleet.New(db),
		support: support.New(db), tenancy: tenancy.New(db),
		settings: settings,
	}, nil
}

func (r *replica) siteHandler(db *sql.DB, audience string, ep site, services *replicaServices) (http.Handler, error) {
	identityKey, cursorKey, err := webKeys(r.webKey, audience)
	if err != nil {
		return nil, err
	}
	var control httpapi.ControlSettings
	var nodeInstaller func() string
	var publicCA func() string
	if r.managed != nil {
		if audience == httpapi.Staff {
			control = r.managed
		}
		nodeInstaller = func() string { return r.managed.NodeInstaller(r.managed.Current()) }
		publicCA = r.managed.PublicCA
	} else if r.development && len(r.ca.Certificate) > 0 && len(r.endpoints) > 0 {
		// The local stack already verifies loopback addresses. Render the same
		// public bootstrap material as a managed replica, without a control domain.
		cert, err := x509.ParseCertificate(r.ca.Certificate[0])
		if err != nil {
			return nil, err
		}
		path, err := findRepoFile("deploy/install-node.sh")
		if err != nil {
			return nil, err
		}
		template, err := loadInstallerTemplate(path, "", &caBundle{Active: cert})
		if err != nil {
			return nil, err
		}
		script := renderInstallerEndpoints(template, r.endpoints)
		nodeInstaller = func() string { return script }
		publicCA = func() string { return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})) }
	} else if r.keys != nil && r.keys.CA != nil && r.keys.CA.Active != nil {
		nodeInstaller = func() string { return r.installer }
		rawCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.keys.CA.Active.Raw})
		publicCA = func() string { return string(rawCert) }
	}
	return httpapi.New(httpapi.Config{
		Control:       control,
		NodeInstaller: nodeInstaller,
		PublicCA:      publicCA,
		Audience:      audience, Origin: ep.origin, Static: os.DirFS(ep.dist), TrustedProxyIPs: ep.trustedProxyIPs,
		TLS:      func() *bool { value := ep.tls; return &value }(),
		Identity: identity.New(db, identityKey, r.send), Commerce: services.shop, Key: cursorKey,
		SandboxCheckout: r.development && audience == httpapi.Customer,
		Fleet:           services.inventory, CDN: services.cdn, Subscription: services.subscriptions, Provision: services.provision,
		Routing: services.routing, Metering: metering.New(db), ControlEndpoints: r.endpoints,
		Support: services.support, Tenancy: services.tenancy, Settings: services.settings,
	})
}

func findRepoFile(rel string) (string, error) {
	var starts []string
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	if exe, err := os.Executable(); err == nil {
		starts = append(starts, filepath.Dir(exe))
	}
	for _, start := range starts {
		dir := start
		for {
			candidate := filepath.Join(dir, rel)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate, nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return filepath.Abs(rel)
}

// Validate every handler before a first replica writes cluster identity.
func (r *replica) validateHandlers(db *sql.DB) error {
	services, err := r.buildServices(db)
	if err != nil {
		return err
	}
	for i, audience := range []string{httpapi.Customer, httpapi.Staff} {
		if _, err = r.siteHandler(db, audience, r.sites[i], services); err != nil {
			return err
		}
	}
	return nil
}

func (r *replica) serve(parent context.Context, db *sql.DB) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer func() {
		if r.control != nil {
			_ = r.control.Close()
		}
		for _, site := range r.sites {
			if site.listener != nil {
				_ = site.listener.Close()
			}
		}
	}()
	owner := randomKey()[:16]
	ownerID := hex.EncodeToString(owner)
	rpc, err := newControlServer(db, r.ca, r.trustedCAs, r.server, owner, r.endpoints, r.controlKey, r.managed)
	if err != nil {
		return err
	}
	services, err := r.buildServices(db)
	if err != nil {
		return err
	}
	customerKey, _, err := webKeys(r.webKey, httpapi.Customer)
	if err != nil {
		return err
	}
	accounts := identity.New(db, customerKey, r.send)
	var servers [2]*http.Server
	for i, audience := range []string{httpapi.Customer, httpapi.Staff} {
		ep := r.sites[i]
		if st, err := os.Stat(filepath.Join(ep.dist, "index.html")); err != nil || !st.Mode().IsRegular() {
			return fmt.Errorf("missing %s frontend index.html", audience)
		}
		h, err := r.siteHandler(db, audience, ep, services)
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
		}
		if ep.tls {
			servers[i].TLSConfig = &tls.Config{Certificates: []tls.Certificate{ep.cert}, MinVersion: tls.VersionTLS12}
		}
	}
	if !r.development {
		observations, observationErr := buildKeyObservation(r.keyFiles, r.activeKeys, r.replicaID, time.Now())
		if observationErr != nil {
			return observationErr
		}
		startup, stop := context.WithTimeout(ctx, 5*time.Second)
		observationErr = writeKeyObservation(startup, db, r.replicaID, observations)
		stop()
		if observationErr != nil {
			return observationErr
		}
	}
	for i, s := range servers {
		s.Handler = withHealthMode(ctx, r.sites[i].origin, !r.development, r.sites[i].tls, r.sites[i].trustedProxyIPs, r.check, s.Handler)
	}
	failures := make(chan error, 3)
	var workers sync.WaitGroup
	workers.Go(func() { accounts.RunSecurityMail(ctx) })
	workers.Go(func() { accounts.RunBudgetCleanup(ctx) })
	workers.Go(func() { accounts.RunSuspensionExpiry(ctx) })
	workers.Go(func() { runFulfillment(ctx, services.shop) })
	workers.Go(func() { runRenewals(ctx, services.shop) })
	workers.Go(func() { services.cdn.RunACME(ctx, 15*time.Second) })
	workers.Go(func() { services.cdn.RunLeaseRenewals(ctx) })
	workers.Go(func() { services.cdn.RunSteering(ctx, 15*time.Second) })
	workers.Go(func() { runPlatformSettingsRefresh(ctx, services.settings, r.managed) })
	for i, s := range servers {
		go func(i int, server *http.Server) {
			if r.sites[i].tls {
				failures <- server.ServeTLS(r.sites[i].listener, "", "")
				return
			}
			failures <- server.Serve(r.sites[i].listener)
		}(i, s)
	}
	go func() { failures <- rpc.Serve(r.control) }()
	rotate := make(chan struct{}, 1)
	monitorCtx, stopMonitor := context.WithCancel(ctx)
	if !r.development {
		go r.monitorKeys(monitorCtx, db, rotate)
	}
	log.Printf("EdgeAPI ready, control %s owner %s", r.control.Addr(), ownerID)
	if r.started != nil {
		r.started()
	}
	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-failures:
		if runErr == nil {
			runErr = errors.New("unexpected listener exit")
		}
	case <-rotate:
		runErr = errKeyRotation
	}
	cancel()
	stopMonitor()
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
	if !r.development {
		cleanup, stop := context.WithTimeout(context.Background(), 2*time.Second)
		_ = clearKeyObservation(cleanup, db, r.replicaID)
		stop()
	}
	return runErr
}

func runPlatformSettingsRefresh(ctx context.Context, settings *platformsettings.Service, managed *managedControl) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			call, cancel := context.WithTimeout(ctx, 2*time.Second)
			if managed != nil {
				if err := managed.reload(call); err != nil {
					log.Printf("control domain refresh failed (%T)", err)
				}
			}
			if err := settings.Reload(call); err != nil && !errors.Is(err, platformsettings.ErrNotConfigured) {
				log.Printf("platform settings refresh failed (%T)", err)
			}
			cancel()
		}
	}
}
