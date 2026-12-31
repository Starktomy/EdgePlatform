package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	"edge.local/platform/apps/api/internal/platformsettings"
	"edge.local/platform/apps/api/internal/privatefile"
)

type keyCommandOptions struct {
	operation string
	purpose   keyPurpose
	file      string
	keyFile   string
	revision  uint64
}

func runKeyOperation(ctx context.Context, db *sql.DB, cfg serviceConfig, options keyCommandOptions) error {
	files := cfg.keyFiles()
	if err := files.validate(); err != nil {
		return err
	}
	now := time.Now()
	return withKeyLock(ctx, db, func(conn *sql.Conn) error {
		state, err := ensureKeyVersions(ctx, conn, files, now)
		if err != nil {
			return err
		}
		switch options.operation {
		case "stage":
			return stageKeyVersion(ctx, conn, files, state, options, now)
		case "commit":
			return commitKeyVersion(ctx, conn, files, state, options, now)
		case "retire":
			return retireKeyVersion(ctx, conn, files, state, options, now)
		default:
			return errors.New("key operation must be stage, commit or retire")
		}
	})
}

func maxRevision(state keyState, purpose keyPurpose) uint64 {
	var max uint64
	for _, version := range state.versions[purpose] {
		if version.Revision > max {
			max = version.Revision
		}
	}
	return max
}

func installStagedBytes(target string, raw []byte, private bool) (bool, error) {
	if existing, existingErr := func() ([]byte, error) {
		if private {
			return privatefile.Read(target)
		}
		return readRegularFile(target, 128<<10)
	}(); existingErr == nil {
		if !bytes.Equal(existing, raw) {
			return false, fmt.Errorf("staged target %s already exists with different content", target)
		}
		return false, nil
	} else if !errors.Is(existingErr, os.ErrNotExist) {
		return false, existingErr
	}
	if err := privatefile.CreateAtomic(target, raw, 0400); err != nil {
		return false, err
	}
	return true, nil
}

func stageKeyVersion(ctx context.Context, conn *sql.Conn, files keyFiles, state keyState, options keyCommandOptions, now time.Time) error {
	if options.revision != 0 {
		return errors.New("stage does not accept --revision")
	}
	if _, err := state.activeSet(); err != nil {
		return err
	}
	if len(state.retiring[options.purpose]) != 0 {
		return fmt.Errorf("retire the previous retiring %s version before staging another", options.purpose)
	}
	current, _, _, err := localKeySet(files, state, now)
	if err != nil {
		return fmt.Errorf("local active key set does not match the database: %w", err)
	}
	current.clearSecrets()

	staged, sources, err := readStagedCandidate(files, state, options, now)
	if err != nil {
		return err
	}
	defer sources.clear()
	if len(state.staged[options.purpose]) > 1 {
		return fmt.Errorf("multiple staged %s versions exist", options.purpose)
	}
	if len(state.staged[options.purpose]) == 1 {
		existing := state.staged[options.purpose][0]
		if existing.Digest != staged.digest {
			return fmt.Errorf("a different %s key is already staged", options.purpose)
		}
		if err = installStagedCandidate(files, options, sources); err != nil {
			return err
		}
		fmt.Printf("purpose=%s revision=%d state=staged digest=%x\n", options.purpose, existing.Revision, existing.Digest)
		return nil
	}
	for _, version := range state.versions[options.purpose] {
		if version.Digest == staged.digest {
			return fmt.Errorf("%s key digest was already recorded", options.purpose)
		}
	}
	if options.purpose == purposeWeb || options.purpose == purposeControl {
		for _, other := range []keyPurpose{purposeWeb, purposeControl} {
			for _, version := range state.versions[other] {
				if version.Digest == staged.digest {
					return errors.New("web and control keys must remain independent")
				}
			}
		}
	}
	if err = installStagedCandidate(files, options, sources); err != nil {
		return err
	}

	revision := maxRevision(state, options.purpose) + 1
	if revision == 0 {
		return errors.New("key revision space is exhausted")
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO platform_key_versions
 (id,purpose,revision,digest,state,created_at) VALUES(?,?,?,?,'staged',UTC_TIMESTAMP(6))`,
		randomKey()[:16], options.purpose, revision, staged.digest[:]); err != nil {
		return fmt.Errorf("stage %s key version: %w", options.purpose, err)
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	fmt.Printf("purpose=%s revision=%d state=staged digest=%x\n", options.purpose, revision, staged.digest)
	return nil
}

type stagedCandidate struct {
	digest [32]byte
}

type stagedSources struct {
	secret, cert, key []byte
	certTarget        string
	keyTarget         string
	copySecret        bool
	copyCA            bool
}

func (s *stagedSources) clear() {
	clear(s.secret)
	clear(s.key)
}

func readStagedCandidate(files keyFiles, state keyState, options keyCommandOptions, now time.Time) (stagedCandidate, stagedSources, error) {
	switch options.purpose {
	case purposeWeb, purposeControl:
		if options.keyFile != "" {
			return stagedCandidate{}, stagedSources{}, errors.New("--key-file is only valid for machine_ca")
		}
		target, err := files.stagedPath(options.purpose)
		if err != nil {
			return stagedCandidate{}, stagedSources{}, err
		}
		source := options.file
		if source == "" {
			source = target
		}
		raw, err := privatefile.Read(source)
		if err != nil {
			return stagedCandidate{}, stagedSources{}, fmt.Errorf("read staged %s key: %w", options.purpose, err)
		}
		defer clear(raw)
		key, err := keyFile(source)
		if err != nil {
			return stagedCandidate{}, stagedSources{}, fmt.Errorf("validate staged %s key: %w", options.purpose, err)
		}
		defer clear(key)
		sources := stagedSources{secret: bytes.Clone(raw), copySecret: source != target}
		return stagedCandidate{digest: secretDigest(key)}, sources, nil
	case purposeMachineCA:
		targetCert, targetKey := files.caCert+".next", files.caKey+".next"
		sourceCert, sourceKey := options.file, options.keyFile
		if sourceCert == "" {
			sourceCert = targetCert
		}
		if sourceKey == "" {
			sourceKey = targetKey
		}
		certRaw, err := readRegularFile(sourceCert, 128<<10)
		if err != nil {
			return stagedCandidate{}, stagedSources{}, fmt.Errorf("read staged machine CA certificate: %w", err)
		}
		keyRaw, err := privatefile.Read(sourceKey)
		if err != nil {
			return stagedCandidate{}, stagedSources{}, fmt.Errorf("read staged machine CA key: %w", err)
		}
		defer clear(keyRaw)
		bundle, err := loadCABundle(sourceCert, sourceKey, now)
		if err != nil {
			return stagedCandidate{}, stagedSources{}, err
		}
		candidateDigest := bundle.activeDigest()
		allowed := make(map[[32]byte]bool)
		for _, version := range state.versions[purposeMachineCA] {
			allowed[version.Digest] = true
		}
		allowed[candidateDigest] = true
		required := state.machineTrustDigests()
		required = append(required, candidateDigest)
		if _, _, err := bundle.trustFor(allowed, required, now); err != nil {
			return stagedCandidate{}, stagedSources{}, fmt.Errorf("staged machine CA bundle must retain the active and retiring trust material: %w", err)
		}
		sources := stagedSources{
			cert: bytes.Clone(certRaw), key: bytes.Clone(keyRaw),
			certTarget: targetCert, keyTarget: targetKey,
			copyCA: sourceCert != targetCert || sourceKey != targetKey,
		}
		return stagedCandidate{digest: candidateDigest}, sources, nil
	default:
		return stagedCandidate{}, stagedSources{}, errors.New("unknown key purpose")
	}
}

func installStagedCandidate(files keyFiles, options keyCommandOptions, sources stagedSources) error {
	switch options.purpose {
	case purposeWeb, purposeControl:
		if !sources.copySecret {
			return nil
		}
		target, err := files.stagedPath(options.purpose)
		if err != nil {
			return err
		}
		_, err = installStagedBytes(target, sources.secret, true)
		return err
	case purposeMachineCA:
		if !sources.copyCA {
			return nil
		}
		certCreated, err := installStagedBytes(sources.certTarget, sources.cert, false)
		if err != nil {
			return err
		}
		if _, err = installStagedBytes(sources.keyTarget, sources.key, true); err != nil {
			if certCreated {
				_ = os.Remove(sources.certTarget)
			}
			return err
		}
		return nil
	default:
		return errors.New("unknown key purpose")
	}
}

func verifyStagedCandidate(files keyFiles, state keyState, purpose keyPurpose, candidate keyVersion, now time.Time) error {
	switch purpose {
	case purposeWeb, purposeControl:
		path, err := files.stagedPath(purpose)
		if err != nil {
			return err
		}
		key, err := keyFile(path)
		if err != nil {
			return fmt.Errorf("load staged %s key: %w", purpose, err)
		}
		digest := secretDigest(key)
		clear(key)
		if digest != candidate.Digest {
			return fmt.Errorf("staged %s material no longer matches the recorded digest", purpose)
		}
	case purposeMachineCA:
		bundle, err := loadCABundle(files.caCert+".next", files.caKey+".next", now)
		if err != nil {
			return err
		}
		if bundle.activeDigest() != candidate.Digest {
			return errors.New("staged machine CA material no longer matches the recorded digest")
		}
		allowed := make(map[[32]byte]bool)
		for _, version := range state.versions[purposeMachineCA] {
			allowed[version.Digest] = true
		}
		allowed[candidate.Digest] = true
		required := state.machineTrustDigests()
		required = append(required, candidate.Digest)
		if _, _, err = bundle.trustFor(allowed, required, now); err != nil {
			return errors.New("staged machine CA bundle does not retain the active and retiring trust material")
		}
	default:
		return errors.New("unknown key purpose")
	}
	return nil
}

func lockKeyRows(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM platform_key_versions FOR UPDATE`)
	if err != nil {
		return err
	}
	for rows.Next() {
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	return rows.Close()
}

func commitKeyVersion(ctx context.Context, conn *sql.Conn, files keyFiles, state keyState, options keyCommandOptions, now time.Time) error {
	if options.file != "" || options.keyFile != "" || options.revision != 0 {
		return errors.New("commit accepts only --config and --purpose")
	}
	current, _, _, err := localKeySet(files, state, now)
	if err != nil {
		return fmt.Errorf("local active key set does not match the database: %w", err)
	}
	defer current.clearSecrets()
	if len(state.retiring[options.purpose]) != 0 {
		return fmt.Errorf("retire the previous retiring %s version before committing another", options.purpose)
	}
	if len(state.staged[options.purpose]) != 1 {
		return fmt.Errorf("exactly one staged %s version is required before commit", options.purpose)
	}
	staged := state.staged[options.purpose][0]
	if err := verifyStagedCandidate(files, state, options.purpose, staged, now); err != nil {
		return err
	}

	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = lockKeyRows(ctx, tx); err != nil {
		return err
	}
	state, err = readKeyState(ctx, tx)
	if err != nil {
		return err
	}
	replicas, err := validateObservedActiveSet(ctx, tx, state)
	if err != nil {
		return err
	}
	if err = validateStagedObservationSet(state, staged, replicas); err != nil {
		return err
	}
	if options.purpose == purposeControl {
		next, err := keyFile(files.control + ".next")
		if err != nil {
			return err
		}
		defer clear(next)
		if secretDigest(next) != staged.Digest || current.ControlDigest != state.active[purposeControl].Digest {
			return errors.New("control key material changed during rotation")
		}
		if err = platformsettings.RotateSettings(ctx, tx, current.Control, next); err != nil {
			return fmt.Errorf("rotate platform settings: %w", err)
		}
	}
	if options.purpose == purposeWeb || options.purpose == purposeControl {
		// Revoke existing sessions atomically, including on replicas draining the previous key.
		if _, err = tx.ExecContext(ctx, `UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP(6)
 WHERE revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6)`); err != nil {
			return fmt.Errorf("revoke login sessions: %w", err)
		}
	}
	active := state.active[options.purpose]
	result, err := tx.ExecContext(ctx, `UPDATE platform_key_versions SET state='retiring' WHERE id=? AND state='active'`, active.ID)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("active key version changed during commit")
	}
	result, err = tx.ExecContext(ctx, `UPDATE platform_key_versions
 SET state='active',activated_at=UTC_TIMESTAMP(6) WHERE id=? AND state='staged'`, staged.ID)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("staged key version changed during commit")
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	fmt.Printf("purpose=%s revision=%d state=active previous_revision=%d\n", options.purpose, staged.Revision, active.Revision)
	return nil
}

func retireKeyVersion(ctx context.Context, conn *sql.Conn, files keyFiles, state keyState, options keyCommandOptions, now time.Time) error {
	if options.file != "" || options.keyFile != "" {
		return errors.New("retire accepts only --config, --purpose and optional --revision")
	}
	current, _, _, err := localKeySet(files, state, now)
	if err != nil {
		return fmt.Errorf("local active key set does not match the database: %w", err)
	}
	current.clearSecrets()
	var target *keyVersion
	for _, version := range state.retiring[options.purpose] {
		if options.revision == 0 || version.Revision == options.revision {
			if target != nil {
				return errors.New("multiple retiring versions found; specify --revision")
			}
			copy := version
			target = &copy
		}
	}
	if target == nil {
		return fmt.Errorf("no matching retiring %s key version found", options.purpose)
	}

	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = lockKeyRows(ctx, tx); err != nil {
		return err
	}
	state, err = readKeyState(ctx, tx)
	if err != nil {
		return err
	}
	if _, err = validateObservedActiveSet(ctx, tx, state); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE platform_key_versions
 SET state='retired',retired_at=UTC_TIMESTAMP(6) WHERE id=? AND state='retiring'`, target.ID)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("retiring key version changed during retirement")
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	fmt.Printf("purpose=%s revision=%d state=retired\n", options.purpose, target.Revision)
	return nil
}
