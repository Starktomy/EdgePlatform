package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"edge.local/platform/apps/api/internal/challengemail"
	"edge.local/platform/apps/api/internal/dbwriter"
	"edge.local/platform/apps/api/internal/fleet"
	"edge.local/platform/apps/api/internal/identity"
	"edge.local/platform/apps/api/internal/migrations"
	"github.com/go-sql-driver/mysql"
)

func runServiceCommand(ctx context.Context, command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "service configuration file")
	var schema, role, email, password, output, kind, input, checksum string
	var expires time.Duration
	switch command {
	case "migrate":
		flags.StringVar(&schema, "schema", "", "pinned db/schema.sql")
	case "backup":
		flags.StringVar(&output, "output", "", "private backup output")
		flags.StringVar(&kind, "kind", "logical", "logical backup kind")
		flags.DurationVar(&expires, "expires", 30*24*time.Hour, "backup manifest lifetime")
	case "restore":
		flags.StringVar(&input, "input", "", "backup input")
		flags.StringVar(&checksum, "sha256", "", "expected backup SHA-256")
	case "create-staff":
		flags.StringVar(&role, "role", "", "finance, machine, cdn, proxy or network")
		flags.StringVar(&email, "email", "", "staff login")
		flags.StringVar(&password, "password-file", "", "private staff password file")
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *path == "" ||
		(command == "migrate" && schema == "") || (command == "backup" && output == "") ||
		(command == "restore" && input == "") {
		flags.SetOutput(os.Stderr)
		flags.Usage()
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return errors.New("invalid command arguments")
	}
	cfg, err := readConfig(*path)
	if err != nil {
		return err
	}
	options, err := cfg.Database.options()
	if err != nil {
		return err
	}
	db, err := openDatabase(ctx, options)
	if err != nil {
		return err
	}
	defer db.Close()
	startup, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if command == "migrate" {
		if err = migrations.Apply(startup, db, schema); err != nil {
			return err
		}
		return fleet.New(db).EnsureDefaultPool(startup)
	}
	if command == "restore" {
		if err = runRestore(startup, cfg, input, checksum); err != nil {
			return err
		}
		return migrations.Check(startup, db)
	}
	if err = migrations.Check(startup, db); err != nil {
		return err
	}
	if command == "backup" {
		return runBackup(startup, cfg, output, kind, expires)
	}
	if command == "create-staff" {
		return createStaff(startup, db, role, email, password)
	}
	cancel()
	return cfg.serve(ctx, db, options)
}

func createStaff(ctx context.Context, db *sql.DB, role, email, path string) error {
	people := identity.New(db, nil, nil)
	create := map[string]func(context.Context, string, string) error{
		"machine": people.CreateMachineOperator,
		"network": people.CreateNetworkOperator,
		"finance": people.CreateStaff,
		"proxy":   people.CreateProxyOperator,
		"cdn":     people.CreateCDNOperator,
	}[role]
	if create == nil || email == "" || path == "" {
		return errors.New("create-staff requires a valid --role, --email and --password-file")
	}
	pwd, err := passwordFile(path)
	if err != nil {
		return err
	}
	return create(ctx, email, pwd)
}

func (c serviceConfig) prepare() (*replica, error) {
	r := &replica{}
	var err error
	if r.controlKey, err = keyFile(c.ControlSecretFile); err != nil {
		return nil, fmt.Errorf("control key: %w", err)
	}
	if r.webKey, err = keyFile(c.WebSecretFile); err != nil {
		return nil, fmt.Errorf("web key: %w", err)
	}
	if bytes.Equal(r.controlKey, r.webKey) {
		return nil, errors.New("web and control keys must be independent")
	}
	if r.send, err = challengemail.New(c.SMTP); err != nil {
		return nil, err
	}
	var portalHost string
	for i, cfg := range []siteConfig{c.Portal, c.Console} {
		host, err := originHost(cfg.Origin)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			portalHost = host
		} else if host == portalHost {
			return nil, errors.New("portal and console require distinct hostnames")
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
		if cert.Leaf.VerifyHostname(host) != nil {
			return nil, fmt.Errorf("web certificate does not cover %s", host)
		}
		r.sites[i] = site{origin: cfg.Origin, dist: cfg.StaticDir, cert: cert, trustedProxyIPs: cfg.TrustedProxyIPs}
	}
	r.ca, r.server, err = c.Control.credentials()
	if err != nil {
		return nil, err
	}
	r.endpoints = c.Control.Endpoints
	return r, nil
}

// Bind the first deployment's persistent secrets and device trust root to
// this database. Never replace this marker when a new replica tries to join.
// Listener addresses and leaf certificates may differ or rotate independently.
func (r *replica) clusterDigest() []byte {
	mac := hmac.New(sha256.New, r.controlKey)
	mac.Write([]byte("edge-api/cluster/v1"))
	for _, value := range [][]byte{r.webKey, r.ca.Certificate[0], []byte(r.sites[0].origin), []byte(r.sites[1].origin)} {
		sum := sha256.Sum256(value)
		mac.Write(sum[:])
	}
	return mac.Sum(nil)
}

func (r *replica) join(ctx context.Context, bootstrap, db *sql.DB) error {
	digest := r.clusterDigest()
	_, err := bootstrap.ExecContext(ctx, `INSERT INTO settings_versions(id,category,revision,config_ref,digest)
 VALUES(?,'edge-api.cluster',1,'edge-api/cluster/v1',?) ON DUPLICATE KEY UPDATE id=id`, randomKey()[:16], digest)
	if err != nil {
		return fmt.Errorf("initialize cluster identity: %w", err)
	}
	r.check = func(call context.Context) error {
		var stored []byte
		if err := db.QueryRowContext(call, dbwriter.IdentityQuery).Scan(&stored); err != nil {
			return err
		}
		if !hmac.Equal(stored, digest) {
			return errors.New("replica web key, control key, origins or device CA differ from the initialized cluster")
		}
		now := time.Now()
		for _, leaf := range []time.Time{r.ca.Leaf.NotAfter, r.server.Leaf.NotAfter, r.sites[0].cert.Leaf.NotAfter, r.sites[1].cert.Leaf.NotAfter} {
			if !now.Before(leaf) {
				return errors.New("replica certificate expired")
			}
		}
		return nil
	}
	return nil
}

func (c serviceConfig) serve(ctx context.Context, bootstrap *sql.DB, options *mysql.Config) error {
	r, err := c.prepare()
	if err != nil {
		return err
	}
	for i, addr := range []string{c.Portal.Listen, c.Console.Listen, c.Control.Listen} {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		defer l.Close()
		if i == 2 {
			r.control = l
		} else {
			r.sites[i].listener = l
		}
	}
	// Only the bootstrap connection may initialize an unbound database.
	// The runtime pool stays lazy until all handlers and the binding exist.
	db, err := databasePool(options, r.clusterDigest())
	if err != nil {
		return err
	}
	defer db.Close()
	return r.serve(ctx, db, bootstrap)
}
