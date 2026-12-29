package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	keyStateStaged   = "staged"
	keyStateActive   = "active"
	keyStateRetiring = "retiring"
	keyStateRetired  = "retired"

	keyObservationLease = 6 * time.Second
)

const (
	acquireKeyLock = `SELECT GET_LOCK(CONCAT('edge:keys:', LEFT(SHA2(DATABASE(),256),48)),10)`
	releaseKeyLock = `SELECT RELEASE_LOCK(CONCAT('edge:keys:', LEFT(SHA2(DATABASE(),256),48)))`
)

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

type keyVersion struct {
	ID       []byte
	Purpose  keyPurpose
	Revision uint64
	Digest   [32]byte
	State    string
}

type keyState struct {
	versions map[keyPurpose][]keyVersion
	active   map[keyPurpose]keyVersion
	retiring map[keyPurpose][]keyVersion
	staged   map[keyPurpose][]keyVersion
}

func newKeyState() keyState {
	return keyState{
		versions: make(map[keyPurpose][]keyVersion),
		active:   make(map[keyPurpose]keyVersion),
		retiring: make(map[keyPurpose][]keyVersion),
		staged:   make(map[keyPurpose][]keyVersion),
	}
}

func (s keyState) activeSet() (map[keyPurpose]keyVersion, error) {
	if len(s.active) != len(keyPurposes) {
		return nil, errors.New("platform key versions are incomplete")
	}
	for _, purpose := range keyPurposes {
		if _, ok := s.active[purpose]; !ok {
			return nil, fmt.Errorf("missing active %s key version", purpose)
		}
	}
	return s.active, nil
}

func stateMatchesKeySet(state keyState, keys *loadedKeySet, trust [32]byte) error {
	if keys == nil || keys.CA == nil {
		return errors.New("missing local platform key material")
	}
	active, err := state.activeSet()
	if err != nil {
		return err
	}
	if active[purposeWeb].Digest != keys.WebDigest || active[purposeControl].Digest != keys.ControlDigest ||
		active[purposeMachineCA].Digest != keys.CA.activeDigest() {
		return errors.New("local platform keys differ from the active key set")
	}
	if trust != trustDigest(state.machineTrustDigests()) {
		return errors.New("local machine CA trust bundle differs from the active key set")
	}
	return nil
}

func (s keyState) machineTrustDigests() [][32]byte {
	var digests [][32]byte
	if active, ok := s.active[purposeMachineCA]; ok {
		digests = append(digests, active.Digest)
	}
	for _, version := range s.retiring[purposeMachineCA] {
		digests = append(digests, version.Digest)
	}
	return digests
}

func readKeyState(ctx context.Context, q queryer) (keyState, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,purpose,revision,digest,state
 FROM platform_key_versions ORDER BY purpose,revision`)
	if err != nil {
		return keyState{}, fmt.Errorf("read platform key versions: %w", err)
	}
	defer rows.Close()
	state := newKeyState()
	for rows.Next() {
		var rawID, digest []byte
		var purposeText, versionState string
		var revision uint64
		if err := rows.Scan(&rawID, &purposeText, &revision, &digest, &versionState); err != nil {
			return keyState{}, err
		}
		purpose, err := parseKeyPurpose(purposeText)
		if err != nil || len(rawID) != 16 || len(digest) != 32 || revision == 0 {
			return keyState{}, errors.New("invalid platform key version record")
		}
		version := keyVersion{ID: rawID, Purpose: purpose, Revision: revision, State: versionState}
		copy(version.Digest[:], digest)
		state.versions[purpose] = append(state.versions[purpose], version)
		switch versionState {
		case keyStateActive:
			if _, duplicate := state.active[purpose]; duplicate {
				return keyState{}, fmt.Errorf("multiple active %s key versions", purpose)
			}
			state.active[purpose] = version
		case keyStateRetiring:
			state.retiring[purpose] = append(state.retiring[purpose], version)
		case keyStateStaged:
			state.staged[purpose] = append(state.staged[purpose], version)
		case keyStateRetired:
		default:
			return keyState{}, errors.New("invalid platform key version state")
		}
	}
	if err := rows.Err(); err != nil {
		return keyState{}, err
	}
	return state, nil
}

func withKeyLock(ctx context.Context, db *sql.DB, fn func(*sql.Conn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var acquired sql.NullInt64
	if err := conn.QueryRowContext(ctx, acquireKeyLock).Scan(&acquired); err != nil {
		return fmt.Errorf("acquire platform key lock: %w", err)
	}
	if !acquired.Valid || acquired.Int64 != 1 {
		return errors.New("could not lock platform key versions")
	}
	defer func() {
		release, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(release, releaseKeyLock)
	}()
	return fn(conn)
}

// ensureKeyVersions initializes an empty ledger from the first replica's
// active files. An initialized ledger is never rewritten here.
func ensureKeyVersions(ctx context.Context, conn *sql.Conn, files keyFiles, now time.Time) (keyState, error) {
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return keyState{}, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id FROM platform_key_versions FOR UPDATE`)
	if err != nil {
		return keyState{}, fmt.Errorf("inspect platform key versions: %w", err)
	}
	occupied := rows.Next()
	if err := rows.Err(); err != nil {
		rows.Close()
		return keyState{}, err
	}
	rows.Close()
	if !occupied {
		keys, err := loadActiveKeySet(files, now)
		if err != nil {
			return keyState{}, err
		}
		defer keys.clearSecrets()
		allowed := map[[32]byte]bool{keys.CA.activeDigest(): true}
		if _, _, err = keys.CA.trustFor(allowed, [][32]byte{keys.CA.activeDigest()}, now); err != nil {
			return keyState{}, errors.New("initial machine CA bundle must contain only the active signing CA")
		}
		for _, version := range []struct {
			purpose keyPurpose
			digest  [32]byte
		}{{purposeWeb, keys.WebDigest}, {purposeControl, keys.ControlDigest}, {purposeMachineCA, keys.CA.activeDigest()}} {
			if _, err = tx.ExecContext(ctx, `INSERT INTO platform_key_versions
 (id,purpose,revision,digest,state,created_at,activated_at)
 VALUES(?,?,1,?,'active',UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, randomKey()[:16], version.purpose, version.digest[:]); err != nil {
				return keyState{}, fmt.Errorf("initialize %s key version: %w", version.purpose, err)
			}
		}
		if err = tx.Commit(); err != nil {
			return keyState{}, err
		}
	} else if err = tx.Rollback(); err != nil {
		return keyState{}, err
	}
	state, err := readKeyState(ctx, conn)
	if err != nil {
		return keyState{}, err
	}
	if _, err = state.activeSet(); err != nil {
		return keyState{}, err
	}
	return state, nil
}

// localKeySet chooses the on-disk material matching the active revisions. A
// newly committed version may still live in its .next files until operators
// install it over the active paths.
func localKeySet(files keyFiles, state keyState, now time.Time) (*loadedKeySet, *x509.CertPool, [32]byte, error) {
	active, err := state.activeSet()
	if err != nil {
		return nil, nil, [32]byte{}, err
	}
	var selected loadedKeySet
	for _, purpose := range []keyPurpose{purposeWeb, purposeControl} {
		logical, logicalErr := files.activePath(purpose)
		staged, stagedErr := files.stagedPath(purpose)
		if logicalErr != nil || stagedErr != nil {
			return nil, nil, [32]byte{}, errors.New("invalid platform key paths")
		}
		wanted := active[purpose].Digest
		key, readErr := keyFile(logical)
		if readErr != nil || secretDigest(key) != wanted {
			clear(key)
			key, readErr = keyFile(staged)
			if readErr != nil || secretDigest(key) != wanted {
				clear(key)
				return nil, nil, [32]byte{}, fmt.Errorf("no local %s key matches the active version", purpose)
			}
		}
		if purpose == purposeWeb {
			selected.Web, selected.WebDigest = key, secretDigest(key)
		} else {
			selected.Control, selected.ControlDigest = key, secretDigest(key)
		}
	}
	if err = validateSecretPair(selected.Web, selected.Control); err != nil {
		selected.clearSecrets()
		return nil, nil, [32]byte{}, err
	}

	allowed := make(map[[32]byte]bool)
	for _, version := range state.versions[purposeMachineCA] {
		allowed[version.Digest] = true
	}
	required := state.machineTrustDigests()
	var ca *caBundle
	var roots *x509.CertPool
	var trust [32]byte
	for _, pair := range [][2]string{{files.caCert, files.caKey}, {files.caCert + ".next", files.caKey + ".next"}} {
		bundle, bundleErr := loadCABundle(pair[0], pair[1], now)
		if bundleErr != nil || bundle.activeDigest() != active[purposeMachineCA].Digest {
			continue
		}
		pool, digest, trustErr := bundle.trustFor(allowed, required, now)
		if trustErr != nil {
			continue
		}
		ca, roots, trust = bundle, pool, digest
		break
	}
	if ca == nil {
		selected.clearSecrets()
		return nil, nil, [32]byte{}, errors.New("no local machine CA bundle matches the active version and trusted set")
	}
	selected.CA = ca
	return &selected, roots, trust, nil
}

type keyObservation struct {
	ReplicaID [16]byte
	Purpose   keyPurpose
	State     string
	Revision  uint64
	Digest    [32]byte
	Trust     *[32]byte
}

func resolveRevision(state keyState, purpose keyPurpose, digest [32]byte, wanted string) uint64 {
	for _, version := range state.versions[purpose] {
		if version.Digest == digest && (wanted == "" || version.State == wanted) {
			return version.Revision
		}
	}
	return 0
}

func observationRevision(state keyState, purpose keyPurpose, digest [32]byte, wanted string) uint64 {
	if revision := resolveRevision(state, purpose, digest, wanted); revision != 0 {
		return revision
	}
	return resolveRevision(state, purpose, digest, "")
}

func buildKeyObservation(files keyFiles, state keyState, replicaID []byte, now time.Time) ([]keyObservation, error) {
	if len(replicaID) != 16 {
		return nil, errors.New("invalid replica identifier")
	}
	var id [16]byte
	copy(id[:], replicaID)
	var observations []keyObservation
	activeSelected, _, activeTrust, selectErr := localKeySet(files, state, now)
	if selectErr == nil {
		defer activeSelected.clearSecrets()
	}

	for _, purpose := range []keyPurpose{purposeWeb, purposeControl} {
		var digest [32]byte
		var ok bool
		if selectErr == nil {
			if purpose == purposeWeb {
				digest = activeSelected.WebDigest
			} else {
				digest = activeSelected.ControlDigest
			}
			ok = true
		} else if path, err := files.activePath(purpose); err == nil {
			if key, readErr := keyFile(path); readErr == nil {
				digest = secretDigest(key)
				clear(key)
				ok = true
			}
		}
		if ok {
			observations = append(observations, keyObservation{ReplicaID: id, Purpose: purpose, State: "active",
				Revision: observationRevision(state, purpose, digest, keyStateActive), Digest: digest})
		}
	}

	if selectErr == nil {
		trust := activeTrust
		observations = append(observations, keyObservation{ReplicaID: id, Purpose: purposeMachineCA, State: "active",
			Revision: state.active[purposeMachineCA].Revision, Digest: activeSelected.CA.activeDigest(), Trust: &trust})
	} else {
		for _, pair := range [][2]string{{files.caCert, files.caKey}} {
			if bundle, err := loadCABundle(pair[0], pair[1], now); err == nil {
				all := make([][32]byte, 0, len(bundle.Certificates))
				for _, cert := range bundle.Certificates {
					all = append(all, sha256.Sum256(cert.Raw))
				}
				trust := trustDigest(all)
				digest := bundle.activeDigest()
				observations = append(observations, keyObservation{ReplicaID: id, Purpose: purposeMachineCA, State: "active",
					Revision: observationRevision(state, purposeMachineCA, digest, keyStateActive), Digest: digest, Trust: &trust})
				break
			}
		}
	}

	for _, purpose := range []keyPurpose{purposeWeb, purposeControl} {
		path, err := files.stagedPath(purpose)
		if err != nil {
			continue
		}
		if exists, statErr := fileExistsRegularNoSymlink(path); statErr != nil || !exists {
			continue
		}
		key, digest, readErr := loadStagedSecret(path)
		if readErr != nil {
			continue
		}
		clear(key)
		observations = append(observations, keyObservation{ReplicaID: id, Purpose: purpose, State: "staged",
			Revision: observationRevision(state, purpose, digest, keyStateStaged), Digest: digest})
	}

	if exists, statErr := fileExistsRegularNoSymlink(files.caCert + ".next"); statErr == nil && exists {
		if keyExists, _ := fileExistsRegularNoSymlink(files.caKey + ".next"); keyExists {
			if bundle, err := loadCABundle(files.caCert+".next", files.caKey+".next", now); err == nil {
				allowed := make(map[[32]byte]bool)
				for _, version := range state.versions[purposeMachineCA] {
					allowed[version.Digest] = true
				}
				allowed[bundle.activeDigest()] = true
				unknown := false
				var trusted [][32]byte
				for digest := range bundle.byDigest {
					if allowed[digest] {
						trusted = append(trusted, digest)
					} else {
						unknown = true
					}
				}
				trust := trustDigest(trusted)
				digest := bundle.activeDigest()
				revision := observationRevision(state, purposeMachineCA, digest, keyStateStaged)
				if unknown {
					revision = 0
				}
				observations = append(observations, keyObservation{ReplicaID: id, Purpose: purposeMachineCA, State: "staged",
					Revision: revision, Digest: digest, Trust: &trust})
			}
		}
	}
	return observations, nil
}

func writeKeyObservation(ctx context.Context, db *sql.DB, replicaID []byte, observations []keyObservation) error {
	if len(replicaID) != 16 {
		return errors.New("invalid replica identifier")
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM platform_key_observations WHERE replica_id=?`, replicaID); err != nil {
		return err
	}
	// Publish the entire observation set at one database timestamp, with
	// the same lease for all purposes and both active and staged versions.
	if len(observations) > 0 {
		const tuple = "(?,?,?,?,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)+INTERVAL ? SECOND)"
		values := make([]string, len(observations))
		args := make([]any, 0, 7*len(observations))
		for i, item := range observations {
			var trust any
			if item.Trust != nil {
				trust = item.Trust[:]
			}
			values[i] = tuple
			args = append(args, replicaID, item.Purpose, item.State, item.Revision, item.Digest[:], trust, int64(keyObservationLease/time.Second))
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO platform_key_observations
 (replica_id,purpose,state,revision,digest,trust_digest,observed_at,expires_at)
 VALUES `+strings.Join(values, ","), args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func clearKeyObservation(ctx context.Context, db *sql.DB, replicaID []byte) error {
	_, err := db.ExecContext(ctx, `DELETE FROM platform_key_observations WHERE replica_id=?`, replicaID)
	return err
}

func readLiveKeyObservations(ctx context.Context, q queryer) (map[[16]byte]map[keyPurpose]map[string]keyObservation, error) {
	rows, err := q.QueryContext(ctx, `SELECT replica_id,purpose,state,revision,digest,trust_digest
 FROM platform_key_observations WHERE expires_at>UTC_TIMESTAMP(6)
 ORDER BY replica_id,purpose,state`)
	if err != nil {
		return nil, fmt.Errorf("read replica key observations: %w", err)
	}
	defer rows.Close()
	replicas := make(map[[16]byte]map[keyPurpose]map[string]keyObservation)
	for rows.Next() {
		var rawID, digest, trust []byte
		var purposeText, observationState string
		var revision uint64
		if err := rows.Scan(&rawID, &purposeText, &observationState, &revision, &digest, &trust); err != nil {
			return nil, err
		}
		purpose, err := parseKeyPurpose(purposeText)
		if err != nil || len(rawID) != 16 || len(digest) != 32 || (observationState != "active" && observationState != "staged") {
			return nil, errors.New("invalid replica key observation")
		}
		if (purpose == purposeMachineCA && len(trust) != 32) || (purpose != purposeMachineCA && trust != nil) {
			return nil, errors.New("invalid replica trust observation")
		}
		var id [16]byte
		copy(id[:], rawID)
		item := keyObservation{ReplicaID: id, Purpose: purpose, State: observationState, Revision: revision}
		copy(item.Digest[:], digest)
		if trust != nil {
			var value [32]byte
			copy(value[:], trust)
			item.Trust = &value
		}
		if replicas[id] == nil {
			replicas[id] = make(map[keyPurpose]map[string]keyObservation)
		}
		if replicas[id][purpose] == nil {
			replicas[id][purpose] = make(map[string]keyObservation)
		}
		if _, duplicate := replicas[id][purpose][observationState]; duplicate {
			return nil, errors.New("duplicate replica key observation")
		}
		replicas[id][purpose][observationState] = item
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return replicas, nil
}

func validateObservedActiveSet(ctx context.Context, q queryer, state keyState) (map[[16]byte]map[keyPurpose]map[string]keyObservation, error) {
	replicas, err := readLiveKeyObservations(ctx, q)
	if err != nil {
		return nil, err
	}
	if err = validateActiveObservationSet(state, replicas); err != nil {
		return nil, err
	}
	return replicas, nil
}

func validateActiveObservationSet(state keyState, replicas map[[16]byte]map[keyPurpose]map[string]keyObservation) error {
	active, err := state.activeSet()
	if err != nil {
		return err
	}
	if len(replicas) == 0 {
		return errors.New("no live EdgeAPI replica observations; keep replicas running while rotating keys")
	}
	expectedTrust := trustDigest(state.machineTrustDigests())
	for replicaID, purposes := range replicas {
		for _, purpose := range keyPurposes {
			observed, ok := purposes[purpose]["active"]
			want := active[purpose]
			if !ok || observed.Revision != want.Revision || !bytes.Equal(observed.Digest[:], want.Digest[:]) {
				return fmt.Errorf("replica %x does not observe the active %s key set", replicaID[:4], purpose)
			}
			if purpose == purposeMachineCA && (observed.Trust == nil || !bytes.Equal(observed.Trust[:], expectedTrust[:])) {
				return fmt.Errorf("replica %x does not observe the active machine CA trust bundle", replicaID[:4])
			}
		}
	}
	return nil
}

func validateStagedObservationSet(state keyState, staged keyVersion, replicas map[[16]byte]map[keyPurpose]map[string]keyObservation) error {
	if err := validateActiveObservationSet(state, replicas); err != nil {
		return err
	}
	for replicaID, purposes := range replicas {
		observed, ok := purposes[staged.Purpose]["staged"]
		if !ok || observed.Revision != staged.Revision || observed.Digest != staged.Digest {
			return fmt.Errorf("replica %x has not observed staged %s revision %d", replicaID[:4], staged.Purpose, staged.Revision)
		}
		if staged.Purpose == purposeMachineCA {
			required := state.machineTrustDigests()
			required = append(required, staged.Digest)
			expected := trustDigest(required)
			if observed.Trust == nil || *observed.Trust != expected {
				return fmt.Errorf("replica %x does not retain the overlapping machine CA trust bundle", replicaID[:4])
			}
		}
	}
	return nil
}
