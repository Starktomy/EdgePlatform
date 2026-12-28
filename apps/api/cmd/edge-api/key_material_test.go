package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testCA struct {
	certDER []byte
	certPEM []byte
	keyPEM  []byte
	cert    *x509.Certificate
	key     ed25519.PrivateKey
	digest  [32]byte
}

func makeTestCA(t *testing.T, name string, serial int64) testCA {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	return makeTestCAAt(t, name, serial, now.Add(-time.Hour), now.Add(24*time.Hour))
}

func makeTestCAAt(t *testing.T, name string, serial int64, notBefore, notAfter time.Time) testCA {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{
		certDER: der, cert: cert, key: private, digest: sha256.Sum256(der),
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
	}
}

func makeLeaf(t *testing.T, ca testCA, serial int64) []byte {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "leaf"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, public, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func writeTestFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func testSecret(t *testing.T) ([]byte, []byte) {
	t.Helper()
	raw := make([]byte, 48)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return raw, []byte(base64.RawURLEncoding.EncodeToString(raw))
}

func TestMachineCABundleAndOverlappingTrust(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	oldCA := makeTestCA(t, "old CA", 1)
	newCA := makeTestCA(t, "new CA", 2)
	certPath := filepath.Join(dir, "machine-ca.pem")
	keyPath := filepath.Join(dir, "machine-ca.key")
	writeTestFile(t, certPath, append(bytes.Clone(newCA.certPEM), oldCA.certPEM...), 0600)
	writeTestFile(t, keyPath, newCA.keyPEM, 0600)

	bundle, err := loadCABundle(certPath, keyPath, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Certificates) != 2 || !bundle.Active.Equal(newCA.cert) || bundle.activeDigest() != newCA.digest {
		t.Fatal("active signing CA was not selected from the bundle")
	}
	allowed := map[[32]byte]bool{oldCA.digest: true, newCA.digest: true}
	roots, trust, err := bundle.trustFor(allowed, [][32]byte{newCA.digest, oldCA.digest}, now)
	if err != nil {
		t.Fatal(err)
	}
	if trust != trustDigest([][32]byte{oldCA.digest, newCA.digest}) {
		t.Fatal("trust digest depends on digest order")
	}
	for _, item := range []struct {
		ca testCA
		id int64
	}{{oldCA, 3}, {newCA, 4}} {
		leaf, err := x509.ParseCertificate(makeLeaf(t, item.ca, item.id))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			t.Fatalf("overlapping root rejected: %v", err)
		}
	}

	activeOnly := map[[32]byte]bool{newCA.digest: true, oldCA.digest: true}
	roots, trust, err = bundle.trustFor(activeOnly, [][32]byte{newCA.digest}, now)
	if err != nil {
		t.Fatal(err)
	}
	if trust != trustDigest([][32]byte{newCA.digest}) {
		t.Fatal("retired verification CA stayed in the effective trust digest")
	}
	oldLeaf, _ := x509.ParseCertificate(makeLeaf(t, oldCA, 5))
	if _, err = oldLeaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("retired CA remained trusted")
	}
	missing := [32]byte{9}
	if _, _, err = bundle.trustFor(map[[32]byte]bool{newCA.digest: true, oldCA.digest: true, missing: true},
		[][32]byte{newCA.digest, missing}, now); err == nil {
		t.Fatal("missing retiring verification material accepted")
	}
	if _, _, err = bundle.trustFor(map[[32]byte]bool{newCA.digest: true}, [][32]byte{newCA.digest}, now); err == nil {
		t.Fatal("untracked CA in the bundle accepted")
	}
}

func TestMachineCABundleRejectsInvalidMaterial(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	ca := makeTestCA(t, "CA", 1)
	other := makeTestCA(t, "other", 2)
	leafDER := makeLeaf(t, ca, 3)
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})

	tests := []struct {
		name  string
		certs []byte
		keys  []byte
	}{
		{"mismatched key", ca.certPEM, other.keyPEM},
		{"duplicate CA", append(bytes.Clone(ca.certPEM), ca.certPEM...), ca.keyPEM},
		{"non-CA certificate", leafPEM, ca.keyPEM},
		{"unexpected PEM block", append(append([]byte("comment\n"), ca.certPEM...), []byte("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n")...), ca.keyPEM},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certPath := filepath.Join(dir, tc.name+".pem")
			keyPath := filepath.Join(dir, tc.name+".key")
			writeTestFile(t, certPath, tc.certs, 0600)
			writeTestFile(t, keyPath, tc.keys, 0600)
			if _, err := loadCABundle(certPath, keyPath, now); err == nil {
				t.Fatal("invalid CA bundle accepted")
			}
		})
	}

	certPath := filepath.Join(dir, "ca.pem")
	keyPath := filepath.Join(dir, "ca.key")
	linkPath := filepath.Join(dir, "ca-link.key")
	writeTestFile(t, certPath, ca.certPEM, 0600)
	writeTestFile(t, keyPath, ca.keyPEM, 0600)
	if err := os.Symlink(keyPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCABundle(certPath, linkPath, now); err == nil {
		t.Fatal("symlink private key accepted")
	}
}

func TestMachineCAExpiryScope(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	active := makeTestCA(t, "active CA", 1)
	expired := makeTestCAAt(t, "historical CA", 2, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	dir := t.TempDir()
	certPath := filepath.Join(dir, "machine-ca.pem")
	keyPath := filepath.Join(dir, "machine-ca.key")
	writeTestFile(t, certPath, append(bytes.Clone(active.certPEM), expired.certPEM...), 0600)
	writeTestFile(t, keyPath, active.keyPEM, 0600)
	bundle, err := loadCABundle(certPath, keyPath, now)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[[32]byte]bool{active.digest: true, expired.digest: true}
	if _, _, err = bundle.trustFor(allowed, [][32]byte{active.digest}, now); err != nil {
		t.Fatalf("historical expired CA prevented active trust: %v", err)
	}
	if _, _, err = bundle.trustFor(allowed, [][32]byte{expired.digest}, now); err == nil {
		t.Fatal("expired required CA accepted")
	}
	writeTestFile(t, certPath+".expired", expired.certPEM, 0600)
	writeTestFile(t, keyPath+".expired", expired.keyPEM, 0600)
	if _, err = loadCABundle(certPath+".expired", keyPath+".expired", now); err == nil {
		t.Fatal("expired active signing CA accepted")
	}
}

func testKeyVersion(purpose keyPurpose, revision uint64, digest [32]byte, state string) keyVersion {
	return keyVersion{ID: randomKey()[:16], Purpose: purpose, Revision: revision, Digest: digest, State: state}
}

func stateFromVersions(versions ...keyVersion) keyState {
	state := newKeyState()
	for _, version := range versions {
		state.versions[version.Purpose] = append(state.versions[version.Purpose], version)
		switch version.State {
		case keyStateActive:
			state.active[version.Purpose] = version
		case keyStateRetiring:
			state.retiring[version.Purpose] = append(state.retiring[version.Purpose], version)
		case keyStateStaged:
			state.staged[version.Purpose] = append(state.staged[version.Purpose], version)
		}
	}
	return state
}

func TestLocalKeySetUsesStagedCommittedMaterial(t *testing.T) {
	dir := t.TempDir()
	webRaw, webText := testSecret(t)
	controlRaw, controlText := testSecret(t)
	webNextRaw, webNextText := testSecret(t)
	caOld := makeTestCA(t, "old CA", 1)
	caNew := makeTestCA(t, "new CA", 2)
	files := keyFiles{
		web: filepath.Join(dir, "web.key"), control: filepath.Join(dir, "control.key"),
		caCert: filepath.Join(dir, "machine-ca.pem"), caKey: filepath.Join(dir, "machine-ca.key"),
	}
	writeTestFile(t, files.web, webText, 0600)
	writeTestFile(t, files.control, controlText, 0600)
	writeTestFile(t, files.caCert, caOld.certPEM, 0600)
	writeTestFile(t, files.caKey, caOld.keyPEM, 0600)

	state := stateFromVersions(
		testKeyVersion(purposeWeb, 1, secretDigest(webRaw), keyStateActive),
		testKeyVersion(purposeControl, 1, secretDigest(controlRaw), keyStateActive),
		testKeyVersion(purposeMachineCA, 1, caOld.digest, keyStateActive),
	)
	keys, roots, trust, err := localKeySet(files, state, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer keys.clearSecrets()
	if !bytes.Equal(keys.Web, webRaw) || !bytes.Equal(keys.Control, controlRaw) || keys.CA.Active.Raw == nil ||
		trust != trustDigest([][32]byte{caOld.digest}) {
		t.Fatal("active material did not match the ledger")
	}
	if roots == nil {
		t.Fatal("missing trust roots")
	}

	writeTestFile(t, files.web+".next", webNextText, 0400)
	writeTestFile(t, files.caCert+".next", append(bytes.Clone(caNew.certPEM), caOld.certPEM...), 0400)
	writeTestFile(t, files.caKey+".next", caNew.keyPEM, 0400)
	nextWebDigest := secretDigest(webNextRaw)
	committed := stateFromVersions(
		testKeyVersion(purposeWeb, 1, secretDigest(webRaw), keyStateRetiring),
		testKeyVersion(purposeWeb, 2, nextWebDigest, keyStateActive),
		testKeyVersion(purposeControl, 1, secretDigest(controlRaw), keyStateActive),
		testKeyVersion(purposeMachineCA, 1, caOld.digest, keyStateRetiring),
		testKeyVersion(purposeMachineCA, 2, caNew.digest, keyStateActive),
	)
	keys, roots, trust, err = localKeySet(files, committed, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer keys.clearSecrets()
	if !bytes.Equal(keys.Web, webNextRaw) || keys.CA.activeDigest() != caNew.digest {
		t.Fatal("committed staged material was not selected")
	}
	expectedTrust := trustDigest([][32]byte{caOld.digest, caNew.digest})
	if trust != expectedTrust {
		t.Fatal("overlapping trust set was not active")
	}
	oldLeaf, _ := x509.ParseCertificate(makeLeaf(t, caOld, 4))
	if _, err = oldLeaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal("old verification CA was not retained", err)
	}

	retired := stateFromVersions(
		testKeyVersion(purposeWeb, 1, secretDigest(webRaw), keyStateRetired),
		testKeyVersion(purposeWeb, 2, nextWebDigest, keyStateActive),
		testKeyVersion(purposeControl, 1, secretDigest(controlRaw), keyStateActive),
		testKeyVersion(purposeMachineCA, 1, caOld.digest, keyStateRetired),
		testKeyVersion(purposeMachineCA, 2, caNew.digest, keyStateActive),
	)
	keys, roots, trust, err = localKeySet(files, retired, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer keys.clearSecrets()
	if trust != trustDigest([][32]byte{caNew.digest}) {
		t.Fatal("retired CA remained in the effective trust set")
	}
	if _, err = oldLeaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("retired CA remained trusted at runtime")
	}
}

func TestKeyObservationsRequireOneSetOnEveryReplica(t *testing.T) {
	ca := makeTestCA(t, "CA", 1)
	active := stateFromVersions(
		testKeyVersion(purposeWeb, 1, [32]byte{1}, keyStateActive),
		testKeyVersion(purposeControl, 1, [32]byte{2}, keyStateActive),
		testKeyVersion(purposeMachineCA, 1, ca.digest, keyStateActive),
	)
	trust := trustDigest([][32]byte{ca.digest})
	makeReplica := func(id byte) map[keyPurpose]map[string]keyObservation {
		var replica [16]byte
		replica[0] = id
		return map[keyPurpose]map[string]keyObservation{
			purposeWeb: {"active": {ReplicaID: replica, Purpose: purposeWeb, State: "active", Revision: 1, Digest: [32]byte{1}}},
			purposeControl: {"active": {ReplicaID: replica, Purpose: purposeControl, State: "active", Revision: 1,
				Digest: [32]byte{2}}},
			purposeMachineCA: {"active": {ReplicaID: replica, Purpose: purposeMachineCA, State: "active", Revision: 1,
				Digest: ca.digest, Trust: &trust}},
		}
	}
	replicas := map[[16]byte]map[keyPurpose]map[string]keyObservation{}
	for id := byte(1); id <= 2; id++ {
		var key [16]byte
		key[0] = id
		replicas[key] = makeReplica(id)
	}
	if err := validateActiveObservationSet(active, replicas); err != nil {
		t.Fatal(err)
	}
	var first [16]byte
	first[0] = 1
	replicas[first][purposeWeb]["active"] = keyObservation{ReplicaID: first, Purpose: purposeWeb,
		State: "active", Revision: 1, Digest: [32]byte{9}}
	if err := validateActiveObservationSet(active, replicas); err == nil {
		t.Fatal("divergent active key set accepted")
	}
	delete(replicas, first)
	if err := validateActiveObservationSet(active, nil); err == nil {
		t.Fatal("activation accepted without live replicas")
	}

	nextCA := makeTestCA(t, "next CA", 2)
	staged := testKeyVersion(purposeMachineCA, 2, nextCA.digest, keyStateStaged)
	stagedState := active
	stagedState.versions[purposeMachineCA] = append(stagedState.versions[purposeMachineCA], staged)
	stagedState.staged[purposeMachineCA] = []keyVersion{staged}
	overlap := trustDigest([][32]byte{ca.digest, nextCA.digest})
	stagedReplicas := map[[16]byte]map[keyPurpose]map[string]keyObservation{}
	for id := byte(1); id <= 2; id++ {
		var key [16]byte
		key[0] = id
		entry := makeReplica(id)
		entry[purposeMachineCA]["staged"] = keyObservation{ReplicaID: key, Purpose: purposeMachineCA,
			State: "staged", Revision: 2, Digest: nextCA.digest, Trust: &overlap}
		stagedReplicas[key] = entry
	}
	if err := validateStagedObservationSet(stagedState, staged, stagedReplicas); err != nil {
		t.Fatal(err)
	}
	stagedReplicas[first][purposeMachineCA]["staged"] = keyObservation{ReplicaID: first, Purpose: purposeMachineCA,
		State: "staged", Revision: 2, Digest: nextCA.digest, Trust: &trust}
	if err := validateStagedObservationSet(stagedState, staged, stagedReplicas); err == nil {
		t.Fatal("staged machine CA without the overlapping old CA accepted")
	}
}

func TestTrustDigestOrderingAndUniqueness(t *testing.T) {
	a := makeTestCA(t, "a", 1).digest
	b := makeTestCA(t, "b", 2).digest
	if trustDigest([][32]byte{a, b}) != trustDigest([][32]byte{b, a, a}) {
		t.Fatal("trust digest is not canonical")
	}
	if trustDigest([][32]byte{a}) == trustDigest([][32]byte{a, b}) {
		t.Fatal("trust digest omitted a certificate")
	}
}
