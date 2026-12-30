package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"edge.local/platform/apps/api/internal/commerce"
	"edge.local/platform/apps/api/internal/fleet"
	"edge.local/platform/apps/api/internal/identity"
	"edge.local/platform/apps/api/internal/migrations"
	"github.com/go-sql-driver/mysql"
)

func seedDevelopment(ctx context.Context, db *sql.DB, dir string) error {
	staff := identity.New(db, randomKey(), nil)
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
	password, err := os.ReadFile(filepath.Join(dir, "staff-password"))
	if err != nil {
		return err
	}
	if err := staff.ProvisionStaff(ctx, "finance@example.test", strings.TrimSpace(string(password)), "finance", true); err != nil {
		return fmt.Errorf("create local finance identity: %w", err)
	}
	machinePassword, err := os.ReadFile(filepath.Join(dir, "machine-password"))
	if err != nil {
		return err
	}
	if err := staff.ProvisionStaff(ctx, "machine@example.test", strings.TrimSpace(string(machinePassword)), "machine", true); err != nil {
		return fmt.Errorf("create machine operator: %w", err)
	}
	if err := staff.ProvisionStaff(ctx, "cdn@example.test", strings.TrimSpace(string(password)), "cdn", true); err != nil {
		return fmt.Errorf("create CDN operator: %w", err)
	}
	if err := staff.ProvisionStaff(ctx, "catalog@example.test", strings.TrimSpace(string(password)), "catalog", true); err != nil {
		return fmt.Errorf("create catalog operator: %w", err)
	}
	if err := staff.ProvisionStaff(ctx, "customers@example.test", strings.TrimSpace(string(password)), "customers", true); err != nil {
		return fmt.Errorf("create customer operator: %w", err)
	}
	if err := staff.ProvisionStaff(ctx, "support@example.test", strings.TrimSpace(string(password)), "support", true); err != nil {
		return fmt.Errorf("create support operator: %w", err)
	}
	if err := staff.ProvisionStaff(ctx, "proxy@example.test", strings.TrimSpace(string(password)), "proxy", true); err != nil {
		return fmt.Errorf("create proxy operator: %w", err)
	}
	if err := staff.ProvisionStaff(ctx, "superadmin@example.test", strings.TrimSpace(string(password)), "superadmin", true); err != nil {
		return fmt.Errorf("create development superadmin: %w", err)
	}
	for _, email := range []string{"network@example.test", "reviewer-one@example.test", "reviewer-two@example.test"} {
		if err := staff.ProvisionStaff(ctx, email, strings.TrimSpace(string(password)), "network", true); err != nil {
			return fmt.Errorf("create network operator: %w", err)
		}
	}

	return nil
}

func developmentDB(ctx context.Context, socket, name string) (*sql.DB, error) {
	cfg := mysql.NewConfig()
	cfg.Net = "unix"
	cfg.Addr = socket
	cfg.DBName = name
	cfg.User = os.Getenv("EDGE_DEV_DB_USER")
	if cfg.User == "" {
		cfg.User = "root"
	}

	return openDatabase(ctx, cfg)
}

func runDevelopment(ctx context.Context, args []string) error {
	socket, name, dir := os.Getenv("TEST_DB_SOCKET"), os.Getenv("EDGE_DEV_DB"), os.Getenv("EDGE_DEV_DIR")
	if socket == "" || !regexp.MustCompile("^edge_dev_[a-f0-9]{16}$").MatchString(name) || !filepath.IsAbs(dir) {
		return errors.New("invalid development settings (use tools/dev.sh)")
	}
	db, err := developmentDB(ctx, socket, name)
	if err != nil {
		return err
	}
	defer db.Close()
	if len(args) == 2 {
		switch args[0] {
		case "cdn-status-dev", "cdn-publish-dev":
			return runCDNDev(ctx, db, args[0], args[1])
		case "replica-dev":
			return inheritedReplica(ctx, db, dir, args[1])
		}
	}
	if len(args) != 1 || (args[0] != "dev" && args[0] != "dev-ha") {
		return errors.New("invalid development invocation")
	}
	// Only the parent initializes the disposable database. Both child
	// replicas then exercise exactly the schema installed by edge-api migrate.
	if err = migrations.Apply(ctx, db, "db/schema.sql"); err != nil {
		return fmt.Errorf("migrate development database: %w", err)
	}
	if _, err = db.ExecContext(ctx, "INSERT INTO forward_control(id,http_port,socks_port) VALUES (1,?,?)",
		os.Getenv("EDGE_FORWARD_HTTP_PORT"), os.Getenv("EDGE_FORWARD_SOCKS_PORT")); err != nil {
		return fmt.Errorf("configure development ports: %w", err)
	}
	if err = seedDevelopment(ctx, db, dir); err != nil {
		return err
	}
	ports := []string{"EDGE_PORTAL_PORT", "EDGE_CONSOLE_PORT", "EDGE_CONTROL_PORT_1"}
	if args[0] == "dev-ha" {
		ports = append(ports, "EDGE_CONTROL_PORT_2")
	}
	var listeners []*net.TCPListener
	var endpoints []string
	for i, key := range ports {
		value := os.Getenv(key)
		if value == "" {
			value = []string{"28443", "29443", "0", "0"}[i]
		}
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return fmt.Errorf("invalid %s", key)
		}
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
		if err != nil {
			return err
		}
		defer l.Close()
		listeners = append(listeners, l)
		if i >= 2 {
			endpoints = append(endpoints, l.Addr().String())
			if err = os.WriteFile(filepath.Join(dir, fmt.Sprintf("control-%d.addr", i-1)), []byte(l.Addr().String()), 0600); err != nil {
				return err
			}
		}
	}
	origins := devOrigins(listeners[0], listeners[1])
	started := func() {
		log.Printf("Node endpoints %s", strings.Join(endpoints, ","))
		log.Printf("Development database %s", name)
		log.Printf("Portal %s   Console %s   Local test files %s", origins[0], origins[1], dir)
	}
	if len(endpoints) == 1 {
		return serveDevelopment(ctx, db, dir, listeners[0], listeners[1], listeners[2], endpoints, started)
	}
	// In the HA fixture this process only supervises the test lifetime.
	// It never handles an HTTP request, node connection or background job.
	if err = db.Close(); err != nil {
		return err
	}
	return superviseDevelopment(ctx, dir, listeners, started)
}

func devOrigins(portal, console net.Listener) [2]string {
	return [2]string{fmt.Sprintf("https://localhost:%d", portal.Addr().(*net.TCPAddr).Port),
		"https://" + console.Addr().String()}
}

func serveDevelopment(ctx context.Context, db *sql.DB, dir string, portal, console, control net.Listener, endpoints []string, started func()) error {
	secret, err := controlSecret()
	if err != nil {
		return err
	}
	cert, err := loadCertificate(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		return err
	}
	ca, err := loadCertificate(filepath.Join(dir, "machine-ca.pem"), filepath.Join(dir, "machine-ca.key"))
	if err != nil {
		return err
	}
	serving, err := loadCertificate(filepath.Join(dir, "control.pem"), filepath.Join(dir, "control.key"))
	if err != nil {
		return err
	}
	mail, err := os.OpenFile(filepath.Join(dir, "mailbox.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer mail.Close()
	origins := devOrigins(portal, console)
	r := replica{development: true, started: started, check: db.PingContext, control: control, ca: ca, server: serving,
		endpoints: endpoints, controlKey: secret, webKey: secret,
		sites: [2]site{{listener: portal, origin: origins[0], dist: "apps/portal/dist", cert: cert, tls: true}, {listener: console, origin: origins[1], dist: "apps/console/dist", cert: cert, tls: true}},
		send: func(ctx context.Context, email, purpose, code string) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return json.NewEncoder(mail).Encode(map[string]string{"email": email, "purpose": purpose, "code": code})
		},
	}
	return r.serve(ctx, db)
}

// The local HA test shares two already-bound HTTPS sockets. Linux accepts
// connections in either process, including after the other one is killed.
// A node has a distinct gRPC destination for each replica.
func inheritedReplica(ctx context.Context, db *sql.DB, dir, index string) error {
	if index != "1" && index != "2" {
		return errors.New("invalid test replica index")
	}
	var listeners []net.Listener
	for i := range 3 {
		file := os.NewFile(uintptr(3+i), "listener")
		l, err := net.FileListener(file)
		file.Close()
		if err != nil {
			return err
		}
		defer l.Close()
		addr, ok := l.Addr().(*net.TCPAddr)
		if !ok || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
			return errors.New("test listener must be on loopback")
		}
		listeners = append(listeners, l)
	}
	var endpoints []string
	for _, id := range []string{"1", "2"} {
		raw, err := os.ReadFile(filepath.Join(dir, "control-"+id+".addr"))
		if err != nil {
			return err
		}
		addr, err := net.ResolveTCPAddr("tcp4", string(raw))
		if err != nil || !addr.IP.IsLoopback() || addr.Port == 0 || id == index && addr.String() != listeners[2].Addr().String() {
			return errors.New("invalid test control endpoint")
		}
		endpoints = append(endpoints, string(raw))
	}
	return serveDevelopment(ctx, db, dir, listeners[0], listeners[1], listeners[2], endpoints, nil)
}

func startTestProcess(dir, id string, listeners ...*net.TCPListener) (*exec.Cmd, error) {
	out, err := os.OpenFile(filepath.Join(dir, "control-"+id+".log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	defer out.Close()
	cmd := exec.Command(filepath.Join(dir, "edge-api"), "replica-dev", id)
	cmd.Stdout, cmd.Stderr = out, out
	for _, l := range listeners {
		file, err := l.File()
		if err != nil {
			return nil, err
		}
		defer file.Close()
		cmd.ExtraFiles = append(cmd.ExtraFiles, file)
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

func superviseDevelopment(ctx context.Context, dir string, listeners []*net.TCPListener, started func()) error {
	exits := make(chan string, 2)
	children := make(map[string]*exec.Cmd)
	defer func() {
		for _, child := range children {
			_ = child.Process.Signal(syscall.SIGTERM)
		}
		for range len(children) {
			<-exits
		}
	}()
	for i := range 2 {
		id := strconv.Itoa(i + 1)
		child, err := startTestProcess(dir, id, listeners[0], listeners[1], listeners[2+i])
		if err != nil {
			return err
		}
		children[id] = child
		go func() { _ = child.Wait(); exits <- id }()
		if err = os.WriteFile(filepath.Join(dir, "control-"+id+".pid"), []byte(strconv.Itoa(child.Process.Pid)), 0600); err != nil {
			return err
		}
	}
	for _, l := range listeners {
		_ = l.Close()
	}
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(15 * time.Second)
	defer deadline.Stop()
	ready := false
	for {
		select {
		case <-ctx.Done():
			return nil
		case id := <-exits:
			delete(children, id)
			if ctx.Err() != nil {
				return nil
			}
			if !ready || len(children) == 0 {
				return fmt.Errorf("development replica %s exited", id)
			}
			log.Printf("Development replica %s stopped, continuing with its peer", id)
		case <-deadline.C:
			return errors.New("development replicas failed to start")
		case <-tick.C:
			count := 0
			for id := range children {
				data, err := os.ReadFile(filepath.Join(dir, "control-"+id+".log"))
				if err == nil && strings.Contains(string(data), "EdgeAPI ready,") {
					count++
				}
			}
			if count == 2 {
				deadline.Stop()
				tick.Stop()
				ready = true
				started()
			}
		}
	}
}
