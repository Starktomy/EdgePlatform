package routing

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const encryptedConfigVersion = 1

func (s *Service) sealConfig(changeID []byte, config Config) ([]byte, error) {
	raw, err := json.Marshal(config)
	if err != nil || len(changeID) != 16 {
		return nil, ErrInvalid
	}
	key := sha256.Sum256(append([]byte("edge-routing-config-v1\x00"), s.secret...))
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, ErrInvalid
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := aead.Seal(nil, nonce, raw, changeID)
	out := make([]byte, 1+len(nonce)+len(sealed))
	out[0] = encryptedConfigVersion
	copy(out[1:], nonce)
	copy(out[1+len(nonce):], sealed)
	return out, nil
}

func (s *Service) openConfig(changeID, sealed []byte, config *Config) error {
	if len(changeID) != 16 || len(sealed) < 1+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead ||
		sealed[0] != encryptedConfigVersion {
		return ErrInvalid
	}
	key := sha256.Sum256(append([]byte("edge-routing-config-v1\x00"), s.secret...))
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return ErrInvalid
	}
	nonce := sealed[1 : 1+aead.NonceSize()]
	raw, err := aead.Open(nil, nonce, sealed[1+aead.NonceSize():], changeID)
	if err != nil || len(raw) > 2<<20 || json.Unmarshal(raw, config) != nil {
		return ErrInvalid
	}
	return nil
}

func (s *Service) wireGuardPrivate(linkID, planID []byte, generation uint64) ([]byte, []byte, error) {
	if len(linkID) != 16 || len(planID) != 16 || generation == 0 {
		return nil, nil, ErrInvalid
	}
	digest := hmac.New(sha256.New, s.secret)
	digest.Write([]byte("edge-routing-wireguard-v1\x00"))
	digest.Write(linkID)
	digest.Write(planID)
	var generationBytes [8]byte
	binary.BigEndian.PutUint64(generationBytes[:], generation)
	digest.Write(generationBytes[:])
	private := digest.Sum(nil)
	public, err := curve25519.X25519(private, curve25519.Basepoint)
	if err != nil || len(public) != 32 {
		return nil, nil, ErrInvalid
	}
	return private, public, nil
}
