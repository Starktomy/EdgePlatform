package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"edge.local/platform/apps/api/internal/migrations"
	"github.com/go-sql-driver/mysql"
)

func secureOutput(path string) (*os.File, error) {
	if len(path) > 512 || !filepath.IsAbs(path) {
		return nil, errors.New("backup output must be an absolute path of at most 512 bytes")
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("backup output must be a regular non-symlink file")
		}
		return nil, errors.New("backup output already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	parent := filepath.Dir(path)
	info, err := os.Stat(parent)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("backup output directory must exist and be private")
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
}

// Use the already validated connection options so that the child cannot
// observe a different password if the file is rotated during the operation.
func writeClientDefaults(w io.Writer, cfg *mysql.Config, caFile string) error {
	for _, v := range []string{cfg.User, cfg.Passwd, cfg.Addr, caFile} {
		if strings.ContainsAny(v, "\x00\r\n") {
			return errors.New("invalid control character in database client settings")
		}
	}
	escape := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\t", "\\t", "\b", "\\b")
	var defaults strings.Builder
	defaults.WriteString("[client]\n")
	option := func(key, value string) {
		fmt.Fprintf(&defaults, "%s=\"%s\"\n", key, escape.Replace(value))
	}
	option("user", cfg.User)
	option("password", cfg.Passwd)
	switch cfg.Net {
	case "unix":
		defaults.WriteString("protocol=socket\n")
		option("socket", cfg.Addr)
	case "tcp":
		host, port, err := net.SplitHostPort(cfg.Addr)
		if err != nil || cfg.TLS == nil || cfg.TLS.ServerName != host || cfg.TLS.InsecureSkipVerify {
			return errors.New("database TCP backup and restore require a verified TLS connection")
		}
		defaults.WriteString("protocol=tcp\nssl\nssl-verify-server-cert\n")
		option("host", host)
		option("port", port)
		if caFile != "" {
			option("ssl-ca", caFile)
		}
	default:
		return errors.New("unsupported database connection type")
	}
	_, err := io.WriteString(w, defaults.String())
	return err
}

func runClient(cmd *exec.Cmd, cfg *mysql.Config, caFile string) error {
	defaults, err := os.CreateTemp("", ".edge-client-*.cnf")
	if err != nil {
		return err
	}
	defer os.Remove(defaults.Name())
	if err := writeClientDefaults(defaults, cfg, caFile); err != nil {
		defaults.Close()
		return err
	}
	if err := defaults.Close(); err != nil {
		return err
	}
	// --defaults-file must be the first option. Do not merge in user or
	// machine defaults that could redirect the client to another database.
	cmd.Args = append([]string{cmd.Args[0], "--defaults-file=" + defaults.Name()}, cmd.Args[1:]...)
	cmd.Stderr = io.Discard
	return cmd.Run()
}

func runBackup(ctx context.Context, db *sql.DB, cfg *mysql.Config, caFile, output, kind string, expires time.Duration) error {
	if kind != "logical" {
		return errors.New("only logical backups are supported by this command")
	}
	if expires < time.Second || expires > 365*24*time.Hour {
		return errors.New("backup expiry must be between one second and 365 days")
	}
	return migrations.WithBackup(ctx, db, func(conn *sql.Conn) (err error) {
		file, err := secureOutput(output)
		if err != nil {
			return err
		}
		defer func() {
			if err != nil {
				_ = file.Close()
				_ = os.Remove(output)
			}
		}()
		binary := os.Getenv("MARIADB_DUMP_BIN")
		if binary == "" {
			binary = "mariadb-dump"
		}
		command := exec.CommandContext(ctx, binary, "--single-transaction", "--hex-blob", "--quick",
			"--skip-routines", "--skip-events", "--skip-triggers", "--no-tablespaces",
			"--skip-add-drop-table", "--skip-add-locks", "--skip-disable-keys", cfg.DBName)
		h := sha256.New()
		command.Stdout = io.MultiWriter(file, h)
		if err = runClient(command, cfg, caFile); err != nil {
			return fmt.Errorf("database dump failed: %w", err)
		}
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if info.Size() == 0 {
			return errors.New("database dump is empty")
		}
		if err = file.Sync(); err != nil {
			return err
		}
		if err = file.Close(); err != nil {
			return err
		}
		digest := h.Sum(nil)
		position := []byte(time.Now().UTC().Format(time.RFC3339Nano))
		if _, err = conn.ExecContext(ctx, `INSERT INTO backup_manifests
 (id,kind,storage_ref,sha256,position_key,created_at,expires_at,verified_at,state)
 VALUES(?,?,?,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)+INTERVAL ? SECOND,UTC_TIMESTAMP(6),'verified')`,
			randomKey()[:16], kind, []byte(output), digest, position, int64(expires/time.Second)); err != nil {
			return err
		}
		fmt.Printf("backup=%s sha256=%x\n", output, digest)
		return nil
	})
}

// Stage exactly the bytes that were hashed. Reopening or rewinding the
// operator's input after validation would allow a concurrent replacement or
// in-place edit to change the SQL consumed by the client.
func verifiedSnapshot(ctx context.Context, input, expected string) (_ *os.File, err error) {
	want, err := hex.DecodeString(expected)
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("restore requires --sha256 with 64 hexadecimal digits")
	}
	if !filepath.IsAbs(input) {
		return nil, errors.New("restore input must be an absolute path")
	}
	source, err := os.OpenFile(input, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open restore input: %w", err)
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, errors.New("restore input must be a nonempty regular file")
	}
	snapshot, err := os.CreateTemp("", ".edge-restore-*.sql")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			snapshot.Close()
		}
	}()
	if err = os.Remove(snapshot.Name()); err != nil {
		return nil, err
	}
	h := sha256.New()
	dest := io.MultiWriter(snapshot, h)
	for remaining := info.Size(); remaining > 0; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := io.CopyN(dest, source, min(remaining, 4<<20))
		if err != nil {
			return nil, err
		}
		remaining -= n
	}
	if !bytes.Equal(h.Sum(nil), want) {
		return nil, errors.New("restore input checksum does not match --sha256")
	}
	if _, err = snapshot.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return snapshot, nil
}

func runRestore(ctx context.Context, db *sql.DB, cfg *mysql.Config, caFile, input, expected string) error {
	snapshot, err := verifiedSnapshot(ctx, input, expected)
	if err != nil {
		return err
	}
	defer snapshot.Close()
	return migrations.WithRestore(ctx, db, func() error {
		binary := os.Getenv("MARIADB_BIN")
		if binary == "" {
			binary = "mariadb"
		}
		command := exec.CommandContext(ctx, binary, "--batch", "--binary-mode", "--local-infile=0", "--skip-reconnect", cfg.DBName)
		command.Stdin = snapshot
		if err := runClient(command, cfg, caFile); err != nil {
			return fmt.Errorf("database restore failed: %w", err)
		}
		return nil
	})
}
