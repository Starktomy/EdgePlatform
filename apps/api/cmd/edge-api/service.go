package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"edge.local/platform/apps/api/internal/cdnlogs"
	"edge.local/platform/apps/api/internal/challengemail"
	"edge.local/platform/apps/api/internal/dbwriter"
	"edge.local/platform/apps/api/internal/fleet"
	"edge.local/platform/apps/api/internal/identity"
	"edge.local/platform/apps/api/internal/migrations"
	"edge.local/platform/apps/api/internal/platformsettings"
	"github.com/go-sql-driver/mysql"
)

func runServiceCommand(ctx context.Context, command string, args []string) error {
	if command == "keys" {
		if len(args) == 0 || args[0] != "stage" && args[0] != "commit" && args[0] != "retire" {
			return errors.New("usage: edge-api keys stage|commit|retire --config FILE --purpose web|control|machine_ca")
		}
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "service configuration file")
	var retentionDays, batchLimit int
	var prune bool
	var restoreBatch string
	var schema, role, email, password, output, kind, input, checksum, initialAdmin string
	var apiDir, migrationsDir, staticRoot string
	var keyOperation, keyPurposeText, keyMaterialFile, keyMaterialKeyFile string
	var keyRevision uint64
	var join, empty, emailMFA, bootstrap bool
	var expires time.Duration
	timeout := 2 * time.Minute
	if command == "keys" {
		keyOperation, args = args[0], args[1:]
	}
	if command == "backup" || command == "restore" || command == "migrate" || command == "archive-cdn" {
		flags.DurationVar(&timeout, "timeout", time.Hour, "time limit for the complete database operation")
	}
	switch command {
	case "check-config":
		flags.BoolVar(&join, "join", false, "also verify the existing cluster identity and active keys")
		flags.BoolVar(&empty, "empty", false, "also verify that the target database is empty")
		flags.StringVar(&email, "admin-email", "", "validate the initial staff login before installation")
		flags.StringVar(&password, "admin-password-file", "", "private initial staff password file")
	case "bootstrap":
		flags.StringVar(&apiDir, "api-dir", "/etc/edge-api", "API configuration directory")
		flags.StringVar(&migrationsDir, "migrations-dir", "/etc/edge-migrations", "migrations configuration directory")
		flags.StringVar(&staticRoot, "static-root", "/opt/edge-api/current", "bundled static and installer root")
	case "migrate":
		flags.BoolVar(&bootstrap, "bootstrap", false, "initialize cluster configuration and secrets on first boot")
		flags.StringVar(&apiDir, "api-dir", "/etc/edge-api", "API configuration directory when --bootstrap is set")
		flags.StringVar(&migrationsDir, "migrations-dir", "/etc/edge-migrations", "migrations configuration directory when --bootstrap is set")
		flags.StringVar(&staticRoot, "static-root", "/opt/edge-api/current", "bundled static and installer root when --bootstrap is set")
		flags.StringVar(&initialAdmin, "initial-admin-file", "", "write the generated superadmin login to a new private file on first installation")
		flags.StringVar(&schema, "schema", "", "pinned db/schema.sql")
	case "archive-cdn":
		flags.StringVar(&output, "output", "", "private CDN archive directory")
		flags.IntVar(&retentionDays, "retention-days", 30, "minimum days since both sampling and receipt (2-36500)")
		flags.IntVar(&batchLimit, "batch-limit", 64, "maximum batches per operation (1-512)")
		flags.BoolVar(&prune, "prune", false, "remove old non-WAF details only after verifying a previous export")
		flags.StringVar(&restoreBatch, "restore-batch", "", "restore one archived batch by hex id")
	case "backup":
		flags.StringVar(&output, "output", "", "private backup output")
		flags.StringVar(&kind, "kind", "logical", "logical backup kind")
		flags.DurationVar(&expires, "expires", 30*24*time.Hour, "backup manifest lifetime")
	case "restore":
		flags.StringVar(&input, "input", "", "backup input")
		flags.StringVar(&checksum, "sha256", "", "required backup SHA-256")
	case "create-staff":
		flags.BoolVar(&emailMFA, "email-mfa", false, "require login by email code in addition to the password")
		flags.StringVar(&role, "role", "", "finance, catalog, customers, support, machine, cdn, proxy, network or superadmin")
		flags.StringVar(&email, "email", "", "staff login")
		flags.StringVar(&password, "password-file", "", "private staff password file")
	case "keys":
		flags.StringVar(&keyPurposeText, "purpose", "", "web, control or machine_ca")
		flags.StringVar(&keyMaterialFile, "file", "", "staged material or CA bundle file")
		flags.StringVar(&keyMaterialKeyFile, "key-file", "", "staged machine CA private key file")
		flags.Uint64Var(&keyRevision, "revision", 0, "version to retire")
	}
	parseErr := flags.Parse(args)
	if parseErr != nil || flags.NArg() != 0 || (command != "bootstrap" && *path == "") || join && empty ||
		(command == "migrate" && schema == "") || (command == "backup" && output == "") ||
		(command == "restore" && input == "") || (command == "keys" && keyPurposeText == "") {
		flags.SetOutput(os.Stderr)
		flags.Usage()
		if errors.Is(parseErr, flag.ErrHelp) {
			return nil
		}
		return errors.New("invalid command arguments")
	}
	if timeout <= 0 {
		return errors.New("database operation timeout must be positive")
	}
	if command == "bootstrap" {
		return bootstrapDeployment(apiDir, migrationsDir, staticRoot)
	}
	if command == "migrate" && bootstrap {
		if err := bootstrapDeployment(apiDir, migrationsDir, staticRoot); err != nil {
			return err
		}
	}
	var purpose keyPurpose
	if command == "keys" {
		var parsePurposeErr error
		purpose, parsePurposeErr = parseKeyPurpose(keyPurposeText)
		if parsePurposeErr != nil {
			return parsePurposeErr
		}
	}
	cfg, err := readConfig(*path)
	if err != nil {
		return err
	}
	if command == "ready" {
		return cfg.checkLocalReadiness(ctx)
	}
	if command == "check-config" && (email != "" || password != "") {
		if join || email == "" || password == "" {
			return errors.New("initial staff validation requires --admin-email and --admin-password-file without --join")
		}
		pwd, err := passwordFile(password)
		if err != nil {
			return err
		}
		if _, err := identity.ValidateStaffCredentials(email, pwd); err != nil {
			return errors.New("invalid initial staff email or password")
		}
	}
	options, err := cfg.Database.options()
	if err != nil {
		return err
	}
	if command == "check-config" && !join {
		initial, err := cfg.prepareInitial()
		if err != nil {
			return err
		}
		defer initial.keys.clearSecrets()
		if !empty {
			return nil
		}
	}
	// Backfilling totals and rebuilding indexes can take longer than a
	// normal request. Bound these jobs by their own operation deadline.
	if command == "migrate" || command == "archive-cdn" {
		options.ReadTimeout = timeout
	}
	db, err := openDatabase(ctx, options)
	if err != nil {
		return err
	}
	defer db.Close()
	if command == "backup" || command == "restore" {
		operation, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if command == "backup" {
			return runBackup(operation, db, options, cfg.Database.CAFile, output, kind, expires)
		}
		return runRestore(operation, db, options, cfg.Database.CAFile, input, checksum)
	}
	startup, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if command == "check-config" && empty {
		var tables int
		if err = db.QueryRowContext(startup, "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE()").Scan(&tables); err != nil {
			return err
		}
		if tables != 0 {
			return errors.New("initial installation requires an empty database")
		}
		return nil
	}
	if command == "migrate" {
		var initialize func(*sql.Conn) error
		if initialAdmin != "" {
			initialize = func(conn *sql.Conn) error { return bootstrapAdmin(startup, conn, initialAdmin) }
		}
		if err = migrations.ApplyWithInitializer(startup, db, schema, initialize); err != nil {
			return err
		}
		return fleet.New(db).EnsureDefaultPool(startup)
	}
	if err = migrations.Check(startup, db); err != nil {
		return err
	}
	if command == "archive-cdn" {
		service := cdnlogs.New(db)
		if restoreBatch != "" {
			if prune {
				return errors.New("cannot combine --prune and --restore-batch")
			}
			return service.RestoreArchive(startup, output, restoreBatch)
		}
		n, err := service.Archive(startup, output, retentionDays, batchLimit, prune)
		fmt.Printf("CDN archive processed %d batches, pruning=%t\n", n, prune)
		return err
	}
	if command == "import-1panel" {
		return cfg.importPanelIdentity(startup, db)
	}
	if command == "check-config" {
		// A join must never initialize a second cluster by accident. Only
		// read the existing identity and key set. No leases or listeners.
		r, err := cfg.prepareGeneration(startup, db, cfg.keyFiles(), randomKey()[:16])
		if err != nil {
			return err
		}
		defer r.keys.clearSecrets()
		if err = cfg.configureMail(startup, db, r, false); err != nil {
			return err
		}
		if err = r.validateHandlers(db); err != nil {
			return err
		}
		return r.check(startup)
	}
	if command == "keys" {
		return runKeyOperation(startup, db, cfg, keyCommandOptions{
			operation: keyOperation, purpose: purpose,
			file: keyMaterialFile, keyFile: keyMaterialKeyFile, revision: keyRevision,
		})
	}
	if command == "create-staff" {
		return createStaff(startup, db, role, email, password, emailMFA)
	}
	cancel()
	return cfg.serve(ctx, db, options)
}

func createStaff(ctx context.Context, db *sql.DB, role, email, path string, emailMFA bool) error {
	people := identity.New(db, nil, nil)
	if role == "" || email == "" || path == "" {
		return errors.New("create-staff requires a valid --role, --email and --password-file")
	}
	pwd, err := passwordFile(path)
	if err != nil {
		return err
	}
	return people.ProvisionStaff(ctx, email, pwd, role, emailMFA)
}

func (c serviceConfig) prepareWithKeys(keys *loadedKeySet, roots *x509.CertPool, trust [32]byte) (*replica, error) {
	if keys == nil || keys.CA == nil || roots == nil {
		return nil, errors.New("machine CA and platform keys are required")
	}
	if err := validateSecretPair(keys.Web, keys.Control); err != nil {
		return nil, err
	}
	mail := challengemail.NewDispatcher()
	r := &replica{controlKey: keys.Control, webKey: keys.Web, keys: keys, ca: keys.CA.Pair,
		trustedCAs: roots, caTrustDigest: trust, mail: mail, send: mail.Send}
	var err error
	r.clusterID, err = c.proxyClusterID()
	if err != nil {
		return nil, err
	}
	var portalHost string
	for i, cfg := range []siteConfig{c.Portal, c.Console} {
		var host string
		if cfg.Origin != "" {
			host, err = originHost(cfg.Origin)
			if err != nil {
				return nil, err
			}
			if i == 0 {
				portalHost = host
			} else if host == portalHost {
				return nil, errors.New("portal and console require distinct hostnames")
			}
		}
		if !filepath.IsAbs(cfg.StaticDir) {
			return nil, errors.New("frontend path must be absolute")
		}
		if st, err := os.Stat(filepath.Join(cfg.StaticDir, "index.html")); err != nil || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("missing frontend index for %s", host)
		}
		cert, err := cfg.certificate()
		if err != nil {
			return nil, err
		}
		if cfg.tlsEnabled() {
			if cert.Leaf.VerifyHostname(host) != nil {
				return nil, fmt.Errorf("web certificate does not cover %s", host)
			}
		}
		r.sites[i] = site{origin: cfg.Origin, dist: cfg.StaticDir, cert: cert, tls: cfg.tlsEnabled(), trustedProxyIPs: cfg.TrustedProxyIPs}
	}
	if c.Control.Managed {
		if err = c.Control.validateManaged(); err != nil {
			return nil, err
		}
		return r, nil
	}
	if c.Control.AlpineInstaller != "" {
		return nil, errors.New("Alpine installer requires managed control")
	}
	r.server, err = c.Control.servingCertificate(roots)
	if err != nil {
		return nil, err
	}
	r.endpoints = c.Control.Endpoints
	template, err := loadInstallerTemplate(c.Control.NodeInstaller, "/opt/edge-api/current/install-node.sh", keys.CA)
	if err != nil {
		return nil, err
	}
	r.installer = renderInstallerEndpoints(template, r.endpoints)
	return r, nil
}

func (c serviceConfig) configureMail(ctx context.Context, db *sql.DB, r *replica, initialize bool) error {
	settings, err := platformsettings.New(db, r.controlKey, r.mail.Set)
	if err != nil {
		return err
	}
	err = settings.Reload(ctx)
	if err == nil {
		return nil
	}
	if !errors.Is(err, platformsettings.ErrNotConfigured) {
		return err
	}
	if c.SMTP == (challengemail.Config{}) {
		// A fresh install can configure SMTP in the console. The empty
		// dispatcher rejects all mail until a verified relay is stored.
		return nil
	}
	if initialize {
		return settings.InitializeFromFile(ctx, c.SMTP, nil)
	}
	return r.mail.SetFromFile(c.SMTP)
}

// With proxy-owned hostnames the installation ID replaces the origin digest.
// It is shared across replicas and independent of hostname and key changes.
func (c serviceConfig) proxyClusterID() ([]byte, error) {
	if c.Portal.Origin != "" && c.Console.Origin != "" {
		if c.ClusterID != "" {
			return nil, errors.New("cluster_id is reserved for proxy-managed origins")
		}
		return nil, nil
	}
	for _, site := range []siteConfig{c.Portal, c.Console} {
		if site.Origin != "" || site.tlsEnabled() || len(site.TrustedProxyIPs) == 0 || site.CertFile != "" || site.KeyFile != "" {
			return nil, errors.New("proxy-managed origins require two HTTP listeners behind trusted proxies without website certificates")
		}
	}
	id, err := hex.DecodeString(c.ClusterID)
	if err != nil || len(id) != sha256.Size || bytes.Equal(id, make([]byte, sha256.Size)) {
		return nil, errors.New("proxy-managed origins require a persistent 32-byte hexadecimal cluster_id")
	}
	return id, nil
}

// The database writer binding contains only topology that must remain stable
// across replicas. Rotating key material is tracked separately in
// platform_key_versions so a writer identity check does not pin old secrets.
func (r *replica) clusterDigest() []byte {
	if len(r.clusterID) != 0 {
		return bytes.Clone(r.clusterID)
	}
	h := sha256.New()
	h.Write([]byte("edge-api/cluster/v1"))
	for _, origin := range []string{r.sites[0].origin, r.sites[1].origin} {
		sum := sha256.Sum256([]byte(origin))
		h.Write(sum[:])
	}
	return h.Sum(nil)
}

func (r *replica) join(ctx context.Context, bootstrap *sql.DB) error {
	digest := r.clusterDigest()
	_, err := bootstrap.ExecContext(ctx, `INSERT INTO settings_versions(id,category,revision,config_ref,digest)
 VALUES(?,'edge-api.cluster',1,'edge-api/cluster/v1',?) ON DUPLICATE KEY UPDATE id=id`, randomKey()[:16], digest)
	if err != nil {
		return fmt.Errorf("initialize cluster identity: %w", err)
	}
	return nil
}

func (r *replica) configureCheck(db *sql.DB) {
	digest := r.clusterDigest()
	r.check = func(call context.Context) error {
		var stored []byte
		if err := db.QueryRowContext(call, dbwriter.IdentityQuery).Scan(&stored); err != nil {
			return err
		}
		if !bytes.Equal(stored, digest) {
			return errors.New("replica identity differs from the initialized cluster")
		}
		state, err := readKeyState(call, db)
		if err != nil {
			return err
		}
		if err = stateMatchesKeySet(state, r.keys, r.caTrustDigest); err != nil {
			return err
		}
		if err = r.currentKeyError(); err != nil {
			return err
		}
		now := time.Now()
		effectiveCAs := make(map[[32]byte]bool)
		for _, version := range append([]keyVersion{state.active[purposeMachineCA]}, state.retiring[purposeMachineCA]...) {
			effectiveCAs[version.Digest] = true
		}
		for _, cert := range r.keys.CA.Certificates {
			if effectiveCAs[sha256.Sum256(cert.Raw)] && !now.Before(cert.NotAfter) {
				return errors.New("machine CA certificate expired")
			}
		}
		if r.managed != nil {
			if active := r.managed.active.Load(); active != nil && !now.Before(active.cert.Leaf.NotAfter) {
				return errors.New("managed control certificate expired")
			}
		} else if !now.Before(r.server.Leaf.NotAfter) {
			return errors.New("replica certificate expired")
		}
		for _, site := range r.sites {
			if site.tls && !now.Before(site.cert.Leaf.NotAfter) {
				return errors.New("web certificate expired")
			}
		}
		return nil
	}
}

func (c serviceConfig) bindListeners(r *replica) error {
	var opened []net.Listener
	for i, addr := range []string{c.Portal.Listen, c.Console.Listen, c.Control.Listen} {
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			for _, existing := range opened {
				_ = existing.Close()
			}
			return err
		}
		opened = append(opened, listener)
		if i == 2 {
			r.control = listener
		} else {
			r.sites[i].listener = listener
		}
	}
	return nil
}

func (c serviceConfig) prepareGeneration(ctx context.Context, db *sql.DB, files keyFiles, replicaID []byte) (*replica, error) {
	state, err := readKeyState(ctx, db)
	if err != nil {
		return nil, err
	}
	keys, roots, trust, err := localKeySet(files, state, time.Now())
	if err != nil {
		return nil, err
	}
	r, err := c.prepareWithKeys(keys, roots, trust)
	if err != nil {
		keys.clearSecrets()
		return nil, err
	}
	if c.Control.Managed {
		store, e := platformsettings.New(db, keys.Control, nil)
		if e != nil {
			keys.clearSecrets()
			return nil, e
		}
		r.managed, err = newManagedControl(store, keys.CA, c.Control.NodeInstaller, c.Control.AlpineInstaller)
		if err == nil {
			err = r.managed.reload(ctx)
		}
		if err != nil {
			keys.clearSecrets()
			return nil, err
		}
	}
	r.activeKeys = state
	r.keyFiles = files
	r.replicaID = replicaID
	r.configureCheck(db)
	r.keyRefresh = func(call context.Context, next keyState) error {
		nextKeys, nextRoots, _, err := localKeySet(files, next, time.Now())
		if err != nil {
			return err
		}
		defer nextKeys.clearSecrets()
		if c.Control.Managed {
			if current := r.managed.Current(); current.Domain != "" {
				candidate := &managedControl{ca: nextKeys.CA}
				_, err = candidate.issue(current, time.Now())
			}
			return err
		}
		_, err = c.Control.servingCertificate(nextRoots)
		return err
	}
	return r, nil
}

func (c serviceConfig) prepareInitial() (*replica, error) {
	files := c.keyFiles()
	initialKeys, err := loadActiveKeySet(files, time.Now())
	if err != nil {
		return nil, err
	}
	initialRoots := x509.NewCertPool()
	for _, cert := range initialKeys.CA.Certificates {
		initialRoots.AddCert(cert)
	}
	if stagedCA, stagedErr := loadCABundle(files.caCert+".next", files.caKey+".next", time.Now()); stagedErr == nil {
		for _, cert := range stagedCA.Certificates {
			initialRoots.AddCert(cert)
		}
	}
	initial, err := c.prepareWithKeys(initialKeys, initialRoots, trustDigest([][32]byte{initialKeys.CA.activeDigest()}))
	if err != nil {
		initialKeys.clearSecrets()
		return nil, err
	}
	return initial, nil
}

func (c serviceConfig) serve(ctx context.Context, bootstrap *sql.DB, options *mysql.Config) error {
	files := c.keyFiles()
	initial, err := c.prepareInitial()
	if err != nil {
		return err
	}
	initialKeys := initial.keys
	if err = initial.validateHandlers(bootstrap); err != nil {
		initialKeys.clearSecrets()
		_ = bootstrap.Close()
		return err
	}
	digest := initial.clusterDigest()
	startup, stop := context.WithTimeout(ctx, 10*time.Second)
	err = withKeyLock(startup, bootstrap, func(conn *sql.Conn) error {
		state, err := ensureKeyVersions(startup, conn, files, time.Now())
		if err != nil {
			return err
		}
		keys, _, _, err := localKeySet(files, state, time.Now())
		if err != nil {
			return err
		}
		keys.clearSecrets()
		return initial.join(startup, bootstrap)
	})
	stop()
	initialKeys.clearSecrets()
	_ = bootstrap.Close()
	if err != nil {
		return err
	}

	// The runtime pool checks the stable cluster binding. Active key versions are
	// verified on startup, readiness probes and each generation's monitor.
	db, err := databasePool(options, digest)
	if err != nil {
		return err
	}
	defer db.Close()
	replicaID := randomKey()[:16]
	first := true
	for {
		if ctx.Err() != nil {
			return nil
		}
		r, err := c.prepareGeneration(ctx, db, files, replicaID)
		if err != nil {
			return err
		}
		// Import only on a verified writer, using the active key (possibly .next).
		if err = c.configureMail(ctx, db, r, first); err != nil {
			r.keys.clearSecrets()
			return err
		}
		if !first {
			r.started = nil
		}
		check, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = r.check(check)
		cancel()
		if err != nil {
			r.keys.clearSecrets()
			return err
		}
		if err = c.bindListeners(r); err != nil {
			r.keys.clearSecrets()
			return err
		}
		err = r.serve(ctx, db)
		r.keys.clearSecrets()
		if errors.Is(err, errKeyRotation) {
			first = false
			continue
		}
		return err
	}
}
