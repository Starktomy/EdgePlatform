package proxyidentity

import (
	"bytes"
	"encoding/base64"
	"reflect"
	"testing"
)

func TestDeterministicMaterialMatrix(t *testing.T) {
	secret := bytes.Repeat([]byte{0x5a}, 32)
	principal := "0102030405060708090a0b0c0d0e0f10"
	other := "1112131415161718191a1b1c1d1e1f20"
	for _, protocol := range []string{"vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic", "naive", "anytls", "mieru"} {
		method := ""
		if protocol == "shadowsocks" {
			method = "2022-blake3-aes-256-gcm"
		}
		first, err := WorkerMaterial(protocol, method, secret, principal, principal, 1)
		if err != nil || len(first) == 0 {
			t.Fatalf("%s material: %q %v", protocol, first, err)
		}
		again, err := WorkerMaterial(protocol, method, secret, principal, principal, 1)
		if err != nil || !bytes.Equal(first, again) {
			t.Fatalf("%s derivation is not stable", protocol)
		}
		next, _ := WorkerMaterial(protocol, method, secret, principal, principal, 2)
		otherKey, _ := WorkerMaterial(protocol, method, secret, other, other, 1)
		if bytes.Equal(first, next) || bytes.Equal(first, otherKey) {
			t.Fatalf("%s material did not separate generation or principal", protocol)
		}
	}
	uuid, _ := UUID(secret, "vless", principal, principal, 1)
	if len(uuid) != 36 || uuid[14] != '4' || uuid[19] != '8' && uuid[19] != '9' && uuid[19] != 'a' && uuid[19] != 'b' {
		t.Fatalf("canonical UUID = %q", uuid)
	}
	password, _ := Password(secret, "trojan", principal, principal, 1, 32)
	if len(password) != 43 {
		t.Fatalf("password length = %d", len(password))
	}
	key, _ := ShadowsocksKey(secret, principal, principal, 1, "2022-blake3-aes-256-gcm")
	if len(key) != 32 || base64.StdEncoding.EncodeToString(key) != mustShadowsocks(t, secret, principal, "2022-blake3-aes-256-gcm") {
		t.Fatalf("shadowsocks key mismatch")
	}
	classicKey, err := ShadowsocksKey(secret, principal, principal, 1, "aes-128-gcm")
	if err != nil || len(classicKey) != 16 {
		t.Fatalf("classic shadowsocks key = %d %v", len(classicKey), err)
	}
	serviceID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	serverKey, err := ShadowsocksServerPassword(secret, serviceID, "2022-blake3-aes-256-gcm")
	if err != nil || len(serverKey) != 44 {
		t.Fatalf("server key = %q %v", serverKey, err)
	}
	if _, err := ShadowsocksServerPassword(secret, serviceID, "aes-256-gcm"); err == nil {
		t.Fatal("classic cipher accepted as multi-user server key")
	}
}

func mustShadowsocks(t *testing.T, secret []byte, principal, method string) string {
	t.Helper()
	value, err := ShadowsocksPassword(secret, principal, principal, 1, method)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestInvalidInputsFailClosed(t *testing.T) {
	secret := bytes.Repeat([]byte{1}, 32)
	id := "0102030405060708090a0b0c0d0e0f10"
	if _, err := UUID(make([]byte, 31), "vless", id, id, 1); err == nil {
		t.Fatal("short secret accepted")
	}
	if _, err := Password(secret, "trojan", id, id, 0, 32); err == nil {
		t.Fatal("zero generation accepted")
	}
	if _, err := ShadowsocksKey(secret, id, id, 1, "unknown"); err == nil {
		t.Fatal("unknown cipher accepted")
	}
	if _, err := WorkerMaterial("unsupported", "", secret, id, id, 1); err == nil {
		t.Fatal("unknown protocol accepted")
	}
	if !reflect.DeepEqual(Derive(secret, "a", id, id, 1), Derive(secret, "a", id, id, 1)) {
		t.Fatal("Derive not deterministic")
	}
}
