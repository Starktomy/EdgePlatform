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
