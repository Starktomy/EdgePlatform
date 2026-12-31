// Package proxyidentity derives deterministic subscription credentials so the
// control plane and sing-box workers produce identical client and server data
// without storing plaintext identities.
package proxyidentity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

var ErrUnsupported = errors.New("unsupported proxy identity")

var shadowsocksLengths = map[string]int{
	"2022-blake3-aes-128-gcm": 16,
	"2022-blake3-aes-256-gcm": 32,
	"aes-128-gcm":             16,
	"aes-256-gcm":             32,
	"chacha20-ietf-poly1305":  32,
}

func validHexID(value string) bool {
	if len(value) != 32 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// Derive returns a domain-separated 32-byte identity. Callers must keep the
// secret stable for existing subscriptions and never place it in artifacts.
func Derive(secret []byte, purpose, principal, credential string, generation uint64) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("edge.subscription.v1:"))
	mac.Write([]byte(purpose))
	mac.Write([]byte{0})
	principalRaw, _ := hex.DecodeString(principal)
	credentialRaw, _ := hex.DecodeString(credential)
	mac.Write(principalRaw)
	mac.Write(credentialRaw)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], generation)
	mac.Write(counter[:])
	return mac.Sum(nil)
}

func verifyInputs(secret []byte, principal, credential string, generation uint64) error {
	if len(secret) < 32 || generation == 0 || !validHexID(principal) || !validHexID(credential) {
		return ErrUnsupported
	}
	return nil
}

func UUID(secret []byte, purpose, principal, credential string, generation uint64) (string, error) {
	if err := verifyInputs(secret, principal, credential, generation); err != nil {
		return "", err
	}
	raw := append([]byte(nil), Derive(secret, purpose, principal, credential, generation)[:16]...)
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}

func Password(secret []byte, purpose, principal, credential string, generation uint64, size int) (string, error) {
	if err := verifyInputs(secret, principal, credential, generation); err != nil || size < 16 || size > 32 {
		return "", ErrUnsupported
	}
	return base64.RawURLEncoding.EncodeToString(Derive(secret, purpose, principal, credential, generation)[:size]), nil
}

func Username(secret []byte, purpose, principal, credential string, generation uint64) (string, error) {
	if err := verifyInputs(secret, principal, credential, generation); err != nil {
		return "", err
	}
	return "u" + hex.EncodeToString(Derive(secret, purpose, principal, credential, generation)[:8]), nil
}

func ShadowsocksKey(secret []byte, principal, credential string, generation uint64, method string) ([]byte, error) {
	length := shadowsocksLengths[method]
	if err := verifyInputs(secret, principal, credential, generation); err != nil || length == 0 {
		return nil, ErrUnsupported
	}
	return append([]byte(nil), Derive(secret, "shadowsocks:"+method, principal, credential, generation)[:length]...), nil
}

func ShadowsocksPassword(secret []byte, principal, credential string, generation uint64, method string) (string, error) {
	raw, err := ShadowsocksKey(secret, principal, credential, generation, method)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// ShadowsocksServerPassword derives the shared service key used by
// multi-user Shadowsocks 2022 inbounds. Client configuration concatenates this
// value and the per-user key with a colon.
func ShadowsocksServerPassword(secret []byte, serviceID, method string) (string, error) {
	length := shadowsocksLengths[method]
	if length == 0 || !strings.HasPrefix(method, "2022-") || !validHexID(serviceID) || len(secret) < 32 {
		return "", ErrUnsupported
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("edge.subscription.v1:shadowsocks-server:"))
	mac.Write([]byte(method))
	mac.Write([]byte{0})
	rawService, _ := hex.DecodeString(serviceID)
	mac.Write(rawService)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil)[:length]), nil
}

// WorkerMaterial returns the exact material encoding accepted by the sing-box
// worker for a subscription protocol. The outer proxy artifact is encrypted
// for the target machine before transport.
func WorkerMaterial(protocol, method string, secret []byte, principal, credential string, generation uint64) ([]byte, error) {
	switch protocol {
	case "vless", "vmess":
		uuid, err := UUID(secret, protocol, principal, credential, generation)
		return []byte(uuid), err
	case "trojan", "anytls":
		password, err := Password(secret, protocol, principal, credential, generation, 32)
		return []byte(password), err
	case "hysteria":
		password, err := Password(secret, "hysteria-auth", principal, credential, generation, 32)
		return []byte(password), err
	case "hysteria2":
		password, err := Password(secret, "hysteria2", principal, credential, generation, 32)
		return []byte(password), err
	case "tuic":
		uuid, err := UUID(secret, "tuic", principal, credential, generation)
		if err != nil {
			return nil, err
		}
		password, err := Password(secret, "tuic-password", principal, credential, generation, 32)
		if err != nil {
			return nil, err
		}
		return []byte(uuid + "\n" + password), nil
	case "naive":
		username, err := Username(secret, "naive-user", principal, credential, generation)
		if err != nil {
			return nil, err
		}
		password, err := Password(secret, "naive-password", principal, credential, generation, 32)
		if err != nil {
			return nil, err
		}
		return []byte(username + "\n" + password), nil
	case "mieru":
		username, err := Username(secret, "mieru-user", principal, credential, generation)
		if err != nil {
			return nil, err
		}
		password, err := Password(secret, "mieru-password", principal, credential, generation, 32)
		if err != nil {
			return nil, err
		}
		return []byte(username + "\n" + password), nil
	case "shadowsocks":
		return ShadowsocksKey(secret, principal, credential, generation, method)
	case "shadowtls":
		stlsPass, err := Password(secret, "shadowtls", principal, credential, generation, 32)
		if err != nil {
			return nil, err
		}
		ssPass, err := ShadowsocksPassword(secret, principal, credential, generation, method)
		if err != nil {
			return nil, err
		}
		return []byte(stlsPass + "\n" + ssPass), nil
	default:
		return nil, ErrUnsupported
	}
}
