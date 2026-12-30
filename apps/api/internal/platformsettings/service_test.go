package platformsettings

import (
	"bytes"
	"testing"
)

func TestSMTPEnvelopeIsAuthenticatedAndOpaque(t *testing.T) {
	service := &Service{key: bytes.Repeat([]byte{0x42}, 32)}
	want := persistedSMTP{Address: "smtp.example.test:465", From: "accounts@example.test", Username: "accounts@example.test", Password: "secret-value"}
	sealed, err := service.seal(smtpKey, want)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte(want.Password)) || len(sealed) <= len(want.Password) {
		t.Fatal("SMTP secret was stored in plaintext")
	}
	var got persistedSMTP
	if err = service.open(smtpKey, sealed, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("round trip mismatch: %#v", got)
	}
	sealed[len(sealed)-1] ^= 1
	if err = service.open(smtpKey, sealed, &got); err == nil {
		t.Fatal("tampered SMTP setting accepted")
	}
}

func TestSMTPEnvelopeCannotCrossControlKeys(t *testing.T) {
	one := &Service{key: bytes.Repeat([]byte{1}, 32)}
	other := &Service{key: bytes.Repeat([]byte{2}, 32)}
	sealed, err := one.seal(smtpKey, persistedSMTP{Address: "smtp.example.test:465", From: "a@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	var out persistedSMTP
	if err = other.open(smtpKey, sealed, &out); err == nil {
		t.Fatal("setting decrypted with a different control key")
	}
}

func TestControlDomainTransition(t *testing.T) {
	var c ControlDomain
	for _, domain := range []string{"", "http://control.example", "127.0.0.1", "control.example:7443", "*.test", "control.test/path", "user@control.test", "bad..test", "control.example\nother.example"} {
		if _, err := c.Next(domain, false); err == nil {
			t.Errorf("accepted %q", domain)
		}
	}
	a, err := c.Next(" Control.example.test ", false)
	if err != nil || a.Domain != "control.example.test" || a.Revision != 1 || len(a.Endpoints()) != 1 {
		t.Fatal("first domain failed")
	}
	b, err := a.Next("second.example.test", false)
	if err != nil || b.Previous != a.Domain || b.Revision != 2 || b.Endpoints()[0] != "second.example.test:7443" {
		t.Fatal("switch failed")
	}
	if _, err = b.Next("other.example.test", true); err == nil {
		t.Fatal("changed primary while retiring an alias")
	}
	if newer, err := b.Next(b.Domain, true); err != nil || newer.Previous != "" || newer.Revision != 3 {
		t.Fatal("retirement failed")
	}
	service := &Service{key: bytes.Repeat([]byte{1}, 32)}
	sealed, err := service.seal(controlDomainKey, b)
	if err != nil {
		t.Fatal(err)
	}
	if err = service.open(smtpKey, sealed, &c); err == nil {
		t.Fatal("control domain reused as SMTP payload")
	}
}
