package platformsettings

import (
	"bytes"
	"testing"
)

func TestSMTPEnvelopeIsAuthenticatedAndOpaque(t *testing.T) {
	service := &Service{key: bytes.Repeat([]byte{0x42}, 32)}
	want := persistedSMTP{Address: "smtp.example.test:465", From: "accounts@example.test", Username: "accounts@example.test", Password: "secret-value"}
	sealed, err := service.seal(want)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte(want.Password)) || len(sealed) <= len(want.Password) {
		t.Fatal("SMTP secret was stored in plaintext")
	}
	var got persistedSMTP
	if err = service.open(sealed, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("round trip mismatch: %#v", got)
	}
	sealed[len(sealed)-1] ^= 1
	if err = service.open(sealed, &got); err == nil {
		t.Fatal("tampered SMTP setting accepted")
	}
}

func TestSMTPEnvelopeCannotCrossControlKeys(t *testing.T) {
	one := &Service{key: bytes.Repeat([]byte{1}, 32)}
	other := &Service{key: bytes.Repeat([]byte{2}, 32)}
	sealed, err := one.seal(persistedSMTP{Address: "smtp.example.test:465", From: "a@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	var out persistedSMTP
	if err = other.open(sealed, &out); err == nil {
		t.Fatal("setting decrypted with a different control key")
	}
}
