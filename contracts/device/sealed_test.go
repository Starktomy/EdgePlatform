package device

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestProxyRecipient(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	id := make([]byte, 16)
	original := bytes.Repeat([]byte("test manifest"), 15000)
	data, err := SealProxy(original, pub, id)
	if err != nil || bytes.Contains(data, original[:100]) {
		t.Fatal(err)
	}
	out, err := OpenProxy(data, key, id)
	if err != nil || !bytes.Equal(out, original) {
		t.Fatal(err)
	}
	if _, err = OpenProxy(data, other, id); err == nil {
		t.Fatal("wrong key")
	}
	if _, err = OpenProxy(data, key, bytes.Repeat([]byte{1}, 16)); err == nil {
		t.Fatal("wrong device")
	}
	data[len(data)-1] ^= 1
	if _, err = OpenProxy(data, key, id); err == nil {
		t.Fatal("tampered data")
	}
}
