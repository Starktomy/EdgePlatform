package main

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/challengemail"
	"edge.local/platform/apps/api/internal/migrations"
	"edge.local/platform/apps/api/internal/platformsettings"
	"github.com/go-sql-driver/mysql"
)

const rotationSchemaFile = "../../../../db/schema.sql"

func rotationDatabase(t *testing.T) *sql.DB {
	t.Helper()
	socket := os.Getenv("EDGE_FLEET_TEST_SOCKET")
	if socket == "" {
		t.Skip("set EDGE_FLEET_TEST_SOCKET to an isolated MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr = "root", "unix", socket
	cfg.Timeout = 3 * time.Second
	cfg.ParseTime = true
	cfg.Params = map[string]string{"time_zone": "'+00:00'"}
	connect := func(name string) *sql.DB {
		t.Helper()
		c := cfg.Clone()
		c.DBName = name
		connector, err := mysql.NewConnector(c)
		if err != nil {
			t.Fatal(err)
		}
		db := sql.OpenDB(connector)
		t.Cleanup(func() { db.Close() })
		return db
	}
	admin := connect("")
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	name := "edge_keys_" + hex.EncodeToString(raw)
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name); err != nil {
			t.Error(err)
		}
	})
	db := connect(name)
	if err := migrations.Apply(t.Context(), db, rotationSchemaFile); err != nil {
		t.Fatal(err)
	}
	return db
}

func captureKeyOutput(t *testing.T, call func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = write
	callErr := call()
	_ = write.Close()
	os.Stdout = old
	defer read.Close()
	output, readErr := io.ReadAll(read)
	if readErr != nil {
		t.Fatal(readErr)
	}
	return string(output), callErr
}

func TestKeyRotationLifecycle(t *testing.T) {
	ctx := t.Context()
	db := rotationDatabase(t)
	dir := t.TempDir()
	webRaw, webText := testSecret(t)
	controlRaw, controlText := testSecret(t)
	ca1 := makeTestCA(t, "machine CA one", 1)
	files := keyFiles{
		web: filepath.Join(dir, "web.key"), control: filepath.Join(dir, "control.key"),
		caCert: filepath.Join(dir, "machine-ca.pem"), caKey: filepath.Join(dir, "machine-ca.key"),
	}
	writeTestFile(t, files.web, webText, 0600)
	writeTestFile(t, files.control, controlText, 0600)
	writeTestFile(t, files.caCert, ca1.certPEM, 0600)
	writeTestFile(t, files.caKey, ca1.keyPEM, 0600)
	cfg := serviceConfig{WebSecretFile: files.web, ControlSecretFile: files.control,
		Control: controlConfig{CAFile: files.caCert, CAKeyFile: files.caKey}}

	replicaIDs := [][]byte{randomKey()[:16], randomKey()[:16]}
	writeReplicaObservations := func(replicaID []byte, state keyState, mutate func([]keyObservation) []keyObservation) {
		t.Helper()
		observations, err := buildKeyObservation(files, state, replicaID, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if mutate != nil {
			observations = mutate(observations)
		}
		if err := writeKeyObservation(ctx, db, replicaID, observations); err != nil {
			t.Fatal(err)
		}
	}
	loadState := func() keyState {
		t.Helper()
		state, err := readKeyState(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	if err := withKeyLock(ctx, db, func(conn *sql.Conn) error {
		_, err := ensureKeyVersions(ctx, conn, files, time.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	initial := loadState()
	if initial.active[purposeWeb].Digest != secretDigest(webRaw) || initial.active[purposeControl].Digest != secretDigest(controlRaw) ||
		initial.active[purposeMachineCA].Digest != ca1.digest {
		t.Fatal("initial active key versions were not recorded")
	}

	// Web rotation: stage, verify a divergent replica blocks activation, then
	// observe the staged digest on both replicas and commit/retire.
	_, webNextText := testSecret(t)
	webExternal := filepath.Join(dir, "web.external")
	writeTestFile(t, webExternal, webNextText, 0400)
	stageWeb, err := captureKeyOutput(t, func() error {
		return runKeyOperation(ctx, db, cfg, keyCommandOptions{operation: "stage", purpose: purposeWeb, file: webExternal})
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stageWeb, string(webNextText)) || !strings.Contains(stageWeb, "state=staged") {
		t.Fatal("stage output leaked secret or omitted safe summary")
	}
	if info, statErr := os.Lstat(files.web + ".next"); statErr != nil || info.Mode().Perm() != 0400 || !info.Mode().IsRegular() {
		t.Fatalf("staged web key was not atomically installed as 0400: %v, %v", info, statErr)
	}
	state := loadState()
	webStage := state.staged[purposeWeb][0]
	if webStage.Revision != 2 {
		t.Fatalf("staged web revision = %d", webStage.Revision)
	}
	writeReplicaObservations(replicaIDs[0], state, nil)
	writeReplicaObservations(replicaIDs[1], state, func(items []keyObservation) []keyObservation {
		var filtered []keyObservation
		for _, item := range items {
			if item.Purpose == purposeWeb && item.State == "staged" {
				continue
			}
			filtered = append(filtered, item)
		}
		return filtered
	})
	if _, err := captureKeyOutput(t, func() error {
		return runKeyOperation(ctx, db, cfg, keyCommandOptions{operation: "commit", purpose: purposeWeb})
	}); err == nil || !strings.Contains(err.Error(), "has not observed") {
		t.Fatalf("commit accepted a replica without staged material: %v", err)
	}
	writeReplicaObservations(replicaIDs[1], state, nil)
	commitWeb, err := captureKeyOutput(t, func() error {
		return runKeyOperation(ctx, db, cfg, keyCommandOptions{operation: "commit", purpose: purposeWeb})
	})
	if err != nil || strings.Contains(commitWeb, string(webNextText)) || !strings.Contains(commitWeb, "state=active") {
		t.Fatalf("commit web: %q, %v", commitWeb, err)
	}
	if _, err := captureKeyOutput(t, func() error {
		return runKeyOperation(ctx, db, cfg, keyCommandOptions{operation: "retire", purpose: purposeWeb, revision: 1})
	}); err == nil || !strings.Contains(err.Error(), "does not observe the active") {
		t.Fatalf("retire accepted replicas still observing the old web key: %v", err)
	}

	if err := os.Rename(files.web+".next", files.web); err != nil {
		t.Fatal(err)
	}
	state = loadState()
	writeReplicaObservations(replicaIDs[0], state, nil)
	writeReplicaObservations(replicaIDs[1], state, nil)
	if err := runKeyOperation(ctx, db, cfg, keyCommandOptions{operation: "retire", purpose: purposeWeb, revision: 1}); err != nil {
		t.Fatal(err)
	}
	if state = loadState(); state.versions[purposeWeb][0].State != keyStateRetired {
		t.Fatal("web key was not retired")
	}

	// Control rotation uses the same staged/commit/retire lifecycle.
	settings, err := platformsettings.New(db, controlRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy := challengemail.Config{Address: "relay.example.test:465", From: "accounts@example.test", Username: "admin", PasswordFile: filepath.Join(dir, "smtp-password")}
	writeTestFile(t, legacy.PasswordFile, []byte("synthetic-password"), 0600)
	if err = settings.InitializeFromFile(ctx, legacy, nil); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(legacy.PasswordFile); err != nil {
		t.Fatal(err)
	}
	input := platformsettings.SMTPInput{Address: "other.example.test:465", From: legacy.From, Username: legacy.Username}
	if _, err = settings.SetSMTP(ctx, replicaIDs[0], "operator@example.test", 1, input); !errors.Is(err, platformsettings.ErrInvalid) {
		t.Fatal("reused password for a new relay")
	}
	before, err := settings.SMTP(ctx)
	if err != nil || before.Revision != 1 {
		t.Fatalf("load imported SMTP sender: %v", err)
	}
	if _, err = settings.SetSMTP(ctx, replicaIDs[0], "operator@example.test", 0, input); !errors.Is(err, platformsettings.ErrRevision) {
		t.Fatal("overwrote SMTP settings from bootstrap")
	}
	controlDomain := platformsettings.ControlDomain{Domain: "node.example.test", Revision: 1}
	if err = settings.SaveControlDomain(ctx, replicaIDs[0], controlDomain); err != nil {
		t.Fatal(err)
	}
	if err = settings.SaveControlDomain(ctx, replicaIDs[1], controlDomain); !errors.Is(err, platformsettings.ErrRevision) {
		t.Fatal("overwrote initial control domain")
	}
	controlNext, controlNextText := testSecret(t)
	writeTestFile(t, files.control+".next", controlNextText, 0400)
	if err := runKeyOperation(ctx, db, cfg, keyCommandOptions{operation: "stage", purpose: purposeControl}); err != nil {
		t.Fatal(err)
	}
	state = loadState()
	writeReplicaObservations(replicaIDs[0], state, nil)
	writeReplicaObservations(replicaIDs[1], state, nil)
	if err := runKeyOperation(ctx, db, cfg, keyCommandOptions{operation: "commit", purpose: purposeControl}); err != nil {
		t.Fatal(err)
	}
	var applied bool
	rotated, err := platformsettings.New(db, controlNext, func(config challengemail.Config, password string) error {
		applied = config.From == legacy.From && password == "synthetic-password"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := rotated.ControlDomain(ctx); err != nil || got != controlDomain {
		t.Fatal("control domain lost during key rotation", err)
	}
	controlDomain.Revision++
	if err = settings.SaveControlDomain(ctx, replicaIDs[1], controlDomain); err == nil {
		t.Fatal("retired key updated the control domain")
	}
	if after, err := rotated.SMTP(ctx); err != nil || after != before {
		t.Fatalf("control rotation changed SMTP metadata: %v", err)
	}
	if err = rotated.Reload(ctx); err != nil || !applied {
		t.Fatalf("control rotation lost SMTP credentials: %v", err)
	}
	if err = settings.Reload(ctx); err == nil {
		t.Fatal("retiring control key could read SMTP credentials")
	}
	if err = settings.InitializeFromFile(ctx, challengemail.Config{Address: legacy.Address, From: legacy.From}, nil); err == nil {
		t.Fatal("retiring control key could write SMTP settings")
	}
	if err := os.Rename(files.control+".next", files.control); err != nil {
		t.Fatal(err)
	}
	state = loadState()
	writeReplicaObservations(replicaIDs[0], state, nil)
	writeReplicaObservations(replicaIDs[1], state, nil)
	if err := runKeyOperation(ctx, db, cfg, keyCommandOptions{operation: "retire", purpose: purposeControl, revision: 1}); err != nil {
		t.Fatal(err)
	}

	// Machine CA rotation retains the old CA in the overlapping bundle while
	// renewing devices, then retires verification after the bundle is updated.
	ca2 := makeTestCA(t, "machine CA two", 2)
	writeTestFile(t, files.caCert+".next", append(bytes.Clone(ca2.certPEM), ca1.certPEM...), 0400)
	writeTestFile(t, files.caKey+".next", ca2.keyPEM, 0400)
	if err := runKeyOperation(ctx, db, cfg, keyCommandOptions{operation: "stage", purpose: purposeMachineCA}); err != nil {
		t.Fatal(err)
	}
	state = loadState()
	caStage := state.staged[purposeMachineCA][0]
	writeReplicaObservations(replicaIDs[0], state, nil)
	writeReplicaObservations(replicaIDs[1], state, func(items []keyObservation) []keyObservation {
		for i := range items {
			if items[i].Purpose == purposeMachineCA && items[i].State == "staged" {
				wrong := [32]byte{9}
				items[i].Trust = &wrong
			}
		}
		return items
	})
	if _, err := captureKeyOutput(t, func() error {
		return runKeyOperation(ctx, db, cfg, keyCommandOptions{operation: "commit", purpose: purposeMachineCA})
	}); err == nil || !strings.Contains(err.Error(), "overlapping") {
		t.Fatalf("commit accepted a replica without overlapping CA trust: %v", err)
	}
	writeReplicaObservations(replicaIDs[1], state, nil)
	if err := runKeyOperation(ctx, db, cfg, keyCommandOptions{operation: "commit", purpose: purposeMachineCA}); err != nil {
		t.Fatal(err)
	}
	state = loadState()
	if state.active[purposeMachineCA].Revision != caStage.Revision || state.retiring[purposeMachineCA][0].Revision != 1 {
		t.Fatal("machine CA commit did not keep the previous CA retiring")
	}
	writeReplicaObservations(replicaIDs[0], state, nil)
	writeReplicaObservations(replicaIDs[1], state, nil)
	if err := runKeyOperation(ctx, db, cfg, keyCommandOptions{operation: "retire", purpose: purposeMachineCA, revision: 1}); err != nil {
		t.Fatal(err)
	}
	state = loadState()
	if state.versions[purposeMachineCA][0].State != keyStateRetired {
		t.Fatal("retired machine CA did not enter retired state")
	}
	writeReplicaObservations(replicaIDs[0], state, nil)
	keys, roots, trust, err := localKeySet(files, state, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer keys.clearSecrets()
	if trust != trustDigest([][32]byte{ca2.digest}) {
		t.Fatal("retired CA remained in runtime trust")
	}
	oldLeaf, err := x509.ParseCertificate(makeLeaf(t, ca1, 7))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = oldLeaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("retired CA still verified a client certificate")
	}
}
