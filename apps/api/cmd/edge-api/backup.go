package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func secureOutput(path string) (*os.File, error) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, errors.New("backup output must be an absolute path")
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

func writeClientDefaults(cfg databaseConfig, path string) error {
	pwd, err := passwordFile(cfg.PasswordFile)
	if err != nil && cfg.PasswordFile != "" {
		return err
	}
	var lines []string
	if cfg.User != "" {
		lines = append(lines, "user="+cfg.User)
	}
	if pwd != "" {
		lines = append(lines, "password="+pwd)
	}
	if cfg.Socket != "" {
		lines = append(lines, "socket="+cfg.Socket)
	} else {
		host, port, err := netSplit(cfg.Address)
		if err != nil {
			return err
		}
		lines = append(lines, "host="+host, "port="+strconv.Itoa(port))
		if cfg.CAFile != "" {
			lines = append(lines, "ssl-ca="+cfg.CAFile, "ssl-verify-server-cert")
		}
	}
	return os.WriteFile(path, []byte("[client]\n"+strings.Join(lines, "\n")+"\n"), 0o600)
}

func netSplit(address string) (string, int, error) {
	last := strings.LastIndexByte(address, ':')
	if last <= 0 || last == len(address)-1 {
		return "", 0, errors.New("database address must be host:port")
	}
	port, err := strconv.Atoi(address[last+1:])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("invalid database port")
	}
	return address[:last], port, nil
}

func runBackup(ctx context.Context, cfg serviceConfig, output, kind string, expires time.Duration) (err error) {
	if kind == "" {
		kind = "logical"
	}
	if kind != "logical" {
		return errors.New("only logical backups are supported by this command")
	}
	file, err := secureOutput(output)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(output)
		}
	}()
	defaults, err := os.CreateTemp(filepath.Dir(output), ".edge-client-*")
	if err != nil {
		file.Close()
		_ = os.Remove(output)
		return err
	}
	defaultsPath := defaults.Name()
	defaults.Close()
	defer os.Remove(defaultsPath)
	if err = writeClientDefaults(cfg.Database, defaultsPath); err != nil {
		file.Close()
		_ = os.Remove(output)
		return err
	}
	binary := os.Getenv("MARIADB_DUMP_BIN")
	if binary == "" {
		binary = "mariadb-dump"
	}
	command := exec.CommandContext(ctx, binary, "--defaults-extra-file="+defaultsPath,
		"--single-transaction", "--hex-blob", "--quick", "--skip-routines", "--skip-events", "--skip-triggers",
		"--no-tablespaces", cfg.Database.Name)
	command.Stdout = file
	command.Stderr = io.Discard
	if err = command.Run(); err != nil {
		file.Close()
		_ = os.Remove(output)
		return fmt.Errorf("database dump failed: %w", err)
	}
	if err = file.Sync(); err != nil {
		file.Close()
		_ = os.Remove(output)
		return err
	}
	if err = file.Close(); err != nil {
		_ = os.Remove(output)
		return err
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		_ = os.Remove(output)
		return err
	}
	digest := sha256.Sum256(raw)
	if expires <= 0 || expires > 365*24*time.Hour {
		return errors.New("backup expiry must be between one second and 365 days")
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
	position := []byte(time.Now().UTC().Format(time.RFC3339Nano))
	if _, err = db.ExecContext(ctx, `INSERT INTO backup_manifests
 (id,kind,storage_ref,sha256,position_key,created_at,expires_at,verified_at,state)
 VALUES(?,?,?,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)+INTERVAL ? SECOND,UTC_TIMESTAMP(6),'verified')`,
		randomKey()[:16], kind, []byte(output), digest[:], position, int64(expires/time.Second)); err != nil {
		return err
	}
	fmt.Printf("backup=%s sha256=%s\n", output, hex.EncodeToString(digest[:]))
	return nil
}

func runRestore(ctx context.Context, cfg serviceConfig, input, expected string) error {
	if input == "" || !filepath.IsAbs(input) {
		return errors.New("restore input must be an absolute path")
	}
	info, err := os.Lstat(input)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("restore input must be a regular non-symlink file")
	}
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	if expected != "" && !strings.EqualFold(expected, hex.EncodeToString(digest[:])) {
		return errors.New("restore input checksum does not match --sha256")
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
	var occupied int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TABLES
 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME<>'edge_schema_migrations'`).Scan(&occupied); err != nil {
		return err
	}
	if occupied != 0 {
		return errors.New("restore target is not empty")
	}
	defaults, err := os.CreateTemp(filepath.Dir(input), ".edge-client-*")
	if err != nil {
		return err
	}
	defaultsPath := defaults.Name()
	defaults.Close()
	defer os.Remove(defaultsPath)
	if err := writeClientDefaults(cfg.Database, defaultsPath); err != nil {
		return err
	}
	binary := os.Getenv("MARIADB_BIN")
	if binary == "" {
		binary = "mariadb"
	}
	command := exec.CommandContext(ctx, binary, "--defaults-extra-file="+defaultsPath, "--binary-mode", cfg.Database.Name)
	command.Stdin = strings.NewReader(string(raw))
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		return fmt.Errorf("database restore failed: %w", err)
	}
	return nil
}
