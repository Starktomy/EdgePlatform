package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"edge.local/platform/contracts/device"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

func TestInstallCDNCertificateMaterial(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	machine := random(16)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"site.example"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	tlsPublic, tlsKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, tlsPublic, tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey})
	fingerprint := sha256.Sum256(der)
	fingerprintHex := hex.EncodeToString(fingerprint[:])
	packageRaw, err := json.Marshal(map[string]any{
		"fingerprint": fingerprintHex, "chain_pem": chain, "private_key_pem": key,
	})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := device.SealProxy(packageRaw, public, machine)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := proto.Marshal(&artifact.Manifest{Payload: &artifact.Manifest_Cdn{Cdn: &artifact.CDNPlan{
		Sites: []*artifact.Site{{VerifiedHosts: []string{"site.example"}, CertificateSha256: fingerprint[:], SealedCertificateRef: sealed}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	job := workerJob{dir: dir, machine: machine, seed: private.Seed()}
	var bad artifact.Manifest
	if err = proto.Unmarshal(manifest, &bad); err != nil {
		t.Fatal(err)
	}
	bad.GetCdn().Sites[0].VerifiedHosts = []string{"other.example"}
	wrongName, _ := proto.Marshal(&bad)
	if installCDNCertificates(job, wrongName) == nil {
		t.Fatal("accepted unrelated hostname")
	}
	if _, err = device.CheckServerCertificate(chain, key, random(32), template.DNSNames, time.Now()); err == nil {
		t.Fatal("accepted false leaf fingerprint")
	}
	if _, err = device.CheckServerCertificate(chain, key, fingerprint[:], template.DNSNames, template.NotAfter.Add(time.Minute)); err == nil {
		t.Fatal("accepted expired certificate")
	}
	if err = installCDNCertificates(job, manifest); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{fingerprintHex + ".crt": string(chain), fingerprintHex + ".key": string(key)} {
		path := filepath.Join(dir, "certs", name)
		got, readErr := os.ReadFile(path)
		info, statErr := os.Stat(path)
		if readErr != nil || statErr != nil || string(got) != want || info.Mode().Perm() != 0600 {
			t.Fatalf("%s mode=%v errors=%v/%v", name, info, readErr, statErr)
		}
	}
}

func TestManagedCertificateRecoveryPreservesPartialLocalFiles(t *testing.T) {
	for _, ext := range []string{".crt", ".key"} {
		t.Run(ext, func(t *testing.T) {
			dir, err := os.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			fp := hex.EncodeToString(random(32))
			pair := certificatePackage{Fingerprint: fp, ChainPEM: []byte("cert"), PrivatePEM: []byte("key")}
			if err := atomicWrite(dir, fp+ext, []byte("operator")); err != nil {
				t.Fatal(err)
			}
			checkLocal := func() {
				t.Helper()
				if writeManagedPair(dir, pair) == nil {
					t.Fatal("accepted incomplete operator-owned material")
				}
				if b, _ := filterFileAt(dir, fp+ext, 100); string(b) != "operator" {
					t.Fatal("overwrote local file")
				}
			}
			checkLocal()
			if err := atomicWrite(dir, certOwnerPrefix+fp, certOwner(pair.ChainPEM, pair.PrivatePEM)); err != nil {
				t.Fatal(err)
			}
			checkLocal()
			material := map[string][]byte{".crt": pair.ChainPEM, ".key": pair.PrivatePEM}
			if err := atomicWrite(dir, fp+ext, material[ext]); err != nil {
				t.Fatal(err)
			}
			if err := writeManagedPair(dir, pair); err != nil || !matchesOwner(dir, fp) {
				t.Fatalf("partial managed delivery did not recover: %v", err)
			}
		})
	}
}

func TestWorkerPrunesOnlyAfterCommit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "worker")
	old, next := sha256.Sum256([]byte("previous")), sha256.Sum256([]byte("candidate"))
	for _, h := range [][32]byte{old, next} {
		if err := storeArtifact(dir, h[:], h[:]); err != nil {
			t.Fatal(err)
		}
	}
	check := func(sub, name string, want bool) {
		t.Helper()
		_, err := os.Stat(filepath.Join(dir, sub, name))
		if want && err != nil || !want && !os.IsNotExist(err) {
			t.Fatalf("unexpected %s state: %v", name, err)
		}
	}
	previous, current := hex.EncodeToString(old[:]), hex.EncodeToString(next[:])
	check("artifacts", previous, true)
	check("artifacts", current, true)
	certs, err := os.Open(filepath.Join(dir, "certs"))
	if err != nil {
		t.Fatal(err)
	}
	defer certs.Close()
	for _, fp := range []string{previous, current} {
		if err := writeManagedPair(certs, certificatePackage{Fingerprint: fp, ChainPEM: []byte("cert"), PrivatePEM: []byte("key")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := atomicWrite(certs, "operator.key", []byte("local")); err != nil {
		t.Fatal(err)
	}
	job := workerJob{dir: dir, instruction: &pb.Instruction{ArtifactSha256: next[:], Desired: &pb.Version{Target: &pb.Target{Module: pb.Module_CDN}}}}
	manifest := func(sites ...*artifact.Site) []byte {
		raw, err := proto.Marshal(&artifact.Manifest{Payload: &artifact.Manifest_Cdn{Cdn: &artifact.CDNPlan{Sites: sites}}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	data := manifest(&artifact.Site{CertificateSha256: next[:]})
	if err := installCDNCertificates(job, data); err != nil {
		t.Fatal(err)
	}
	check("certs", previous+".key", true)
	check("certs", current+".key", true)
	pruneVerified(job, data)
	check("artifacts", previous, false)
	check("artifacts", current, true)
	for _, ext := range []string{".key", ".crt"} {
		check("certs", previous+ext, false)
		check("certs", current+ext, true)
	}
	pruneVerified(job, manifest())
	check("certs", current+".key", true)
	check("certs", "operator.key", true)
}

func TestValidCDNCacheRejectsInvalidBounds(t *testing.T) {
	if !validCDNCache(&pb.CDNCacheStats{
		MemoryBytes:      1024,
		MemoryLimit:      4096,
		DiskBytes:        2048,
		DiskPendingBytes: 512,
		DiskLimit:        4096,
	}) {
		t.Fatal("valid stats rejected")
	}
	for _, bad := range []*pb.CDNCacheStats{
		{MemoryLimit: (4 << 30) + 1},
		{DiskLimit: (16 << 30) + 1},
		{MemoryBytes: 100, MemoryLimit: 99},
		{DiskBytes: 100, DiskLimit: 99},
		{DiskBytes: 80, DiskPendingBytes: 21, DiskLimit: 100},
	} {
		if validCDNCache(bad) {
			t.Fatalf("invalid stats accepted: %+v", bad)
		}
	}
}
