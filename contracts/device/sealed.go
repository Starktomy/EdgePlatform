package device

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"io"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"golang.org/x/crypto/ssh"
)

const maxManifest = 4 << 20

var errEnvelope = errors.New("invalid proxy envelope")

// SealProxy additionally encrypts the immutable artifact for the node's
// current certificate. Its expected digest arrives separately over mTLS.
func SealProxy(data []byte, key ed25519.PublicKey, machineID []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > maxManifest || len(machineID) != 16 || len(key) != ed25519.PublicKeySize {
		return nil, errEnvelope
	}
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		return nil, errEnvelope
	}
	recipient, err := agessh.NewEd25519Recipient(pub)
	if err != nil {
		return nil, errEnvelope
	}
	var buf bytes.Buffer
	stream, err := age.Encrypt(&buf, recipient)
	if err != nil {
		return nil, errEnvelope
	}
	if _, err = stream.Write(machineID); err != nil {
		return nil, errEnvelope
	}
	if _, err = stream.Write(data); err != nil {
		return nil, errEnvelope
	}
	if err = stream.Close(); err != nil {
		return nil, errEnvelope
	}
	return buf.Bytes(), nil
}

func OpenProxy(data []byte, key ed25519.PrivateKey, machineID []byte) ([]byte, error) {
	if len(machineID) != 16 || len(key) != ed25519.PrivateKeySize || len(data) > maxManifest+65536 {
		return nil, errEnvelope
	}
	identity, err := agessh.NewEd25519Identity(key)
	if err != nil {
		return nil, errEnvelope
	}
	r, err := age.Decrypt(bytes.NewReader(data), identity)
	if err != nil {
		return nil, errEnvelope
	}
	p, err := io.ReadAll(io.LimitReader(r, maxManifest+17))
	if err != nil || len(p) <= 16 || len(p) > maxManifest+16 || !bytes.Equal(p[:16], machineID) {
		return nil, errEnvelope
	}
	return p[16:], nil
}
