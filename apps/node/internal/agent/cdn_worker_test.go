package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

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
	fingerprint := sha256.Sum256([]byte("certificate"))
	fingerprintHex := hex.EncodeToString(fingerprint[:])
	packageRaw, err := json.Marshal(map[string]any{
		"fingerprint": fingerprintHex, "chain_pem": []byte("chain"), "private_key_pem": []byte("key"),
	})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := device.SealProxy(packageRaw, public, machine)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := proto.Marshal(&artifact.Manifest{Payload: &artifact.Manifest_Cdn{Cdn: &artifact.CDNPlan{
		Sites: []*artifact.Site{{CertificateSha256: fingerprint[:], SealedCertificateRef: sealed}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	job := workerJob{dir: dir, machine: machine, seed: private.Seed()}
	if err = installCDNCertificates(job, manifest); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{fingerprintHex + ".crt": "chain", fingerprintHex + ".key": "key"} {
		path := filepath.Join(dir, "certs", name)
		got, readErr := os.ReadFile(path)
		info, statErr := os.Stat(path)
		if readErr != nil || statErr != nil || string(got) != want || info.Mode().Perm() != 0600 {
			t.Fatalf("%s = %q mode=%v errors=%v/%v", name, got, info, readErr, statErr)
		}
	}
}
