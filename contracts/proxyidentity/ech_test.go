package proxyidentity

import (
	"bytes"
	"encoding/binary"
	"encoding/pem"
	"strings"
	"testing"
)

func TestDeriveECHDeterministicAndWireFormat(t *testing.T) {
	secret := bytes.Repeat([]byte{0x33}, 32)
	serviceID := bytes.Repeat([]byte{0x77}, 16)
	cfg1, key1, err := DeriveECH(secret, serviceID, "Public.Example.Test")
	if err != nil {
		t.Fatal(err)
	}
	cfg2, key2, err := DeriveECH(secret, serviceID, "public.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg1 != cfg2 || key1 != key2 {
		t.Fatal("DeriveECH is not deterministic")
	}

	cfgBlock, cfgRest := pem.Decode([]byte(cfg1))
	if cfgBlock == nil || len(cfgRest) != 0 || cfgBlock.Type != "ECH CONFIGS" {
		t.Fatalf("unexpected ECH CONFIGS PEM: %v", cfgBlock)
	}
	if len(cfgBlock.Bytes) < 6 || binary.BigEndian.Uint16(cfgBlock.Bytes[2:4]) != 0xfe0d {
		t.Fatalf("unexpected ECHConfig header: %x", cfgBlock.Bytes[:min(8, len(cfgBlock.Bytes))])
	}
	if !strings.Contains(string(cfgBlock.Bytes), "public.example.test") {
		t.Fatal("ECHConfig missing lowercase public_name")
	}

	keyBlock, keyRest := pem.Decode([]byte(key1))
	if keyBlock == nil || len(keyRest) != 0 || keyBlock.Type != "ECH KEYS" {
		t.Fatalf("unexpected ECH KEYS PEM: %v", keyBlock)
	}
	if binary.BigEndian.Uint16(keyBlock.Bytes[:2]) != 32 {
		t.Fatalf("unexpected ECH private key length: %d", binary.BigEndian.Uint16(keyBlock.Bytes[:2]))
	}

	if _, _, err := DeriveECH(secret, serviceID, "http://bad"); err == nil {
		t.Fatal("accepted invalid publicName")
	}
}

func TestShadowTLSMaterialAndHysteria2Obfs(t *testing.T) {
	secret := bytes.Repeat([]byte{0x55}, 32)
	mat, err := WorkerMaterial("shadowtls", "2022-blake3-aes-128-gcm", secret, strings.Repeat("a", 32), strings.Repeat("b", 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(string(mat), "\n")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		t.Fatalf("unexpected shadowtls material: %q", string(mat))
	}
	svcID := strings.Repeat("c", 32)
	obfs1, err := Hysteria2ObfsPassword(secret, svcID)
	if err != nil {
		t.Fatal(err)
	}
	obfs2, err := Hysteria2ObfsPassword(secret, svcID)
	if err != nil || obfs1 != obfs2 || len(obfs1) == 0 {
		t.Fatalf("unexpected obfs password: %q %v", obfs1, err)
	}
}
