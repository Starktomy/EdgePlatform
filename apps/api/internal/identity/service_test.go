package identity

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestNormalizeEmail(t *testing.T) {
	got, err := normalizeEmail(" Test+TAG@Example.Test ")
	if got != "test+tag@example.test" || err != nil {
		t.Fatal(got, err)
	}
	for _, in := range []string{"", "raw", "bad@example", "a\n@example.test", "Name <a@example.test>", "a@example.test, b@example.test", "a@a-.test", strings.Repeat("a", 65) + "@example.test"} {
		if _, err := normalizeEmail(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %q", in)
		}
	}
}

func TestPasswordLimits(t *testing.T) {
	for _, test := range []struct {
		p     string
		valid bool
	}{
		{strings.Repeat("x", 11), false}, {strings.Repeat("x", 12), true}, {strings.Repeat("x", 72), true},
		{strings.Repeat("x", 73), false}, {strings.Repeat("中", 11), false}, {strings.Repeat("中", 24), true},
		{strings.Repeat("中", 25), false}, {strings.Repeat("x", 12) + "\x00", false},
	} {
		if validPassword(test.p) != test.valid {
			t.Errorf("incorrect acceptance for %d bytes", len(test.p))
		}
	}
}

func TestProofScope(t *testing.T) {
	key := randomBytes(32)
	s := New(nil, key, nil)
	other := New(nil, key, nil)
	key[0] ^= 1
	first := s.proof(staffMFA, "a", "id", "123456", 1)
	if !bytes.Equal(first, other.proof(staffMFA, "a", "id", "123456", 1)) {
		t.Fatal("key mutated")
	}
	for _, other := range [][]byte{
		s.proof(registration, "a", "id", "123456", 1), s.proof(staffMFA, "b", "id", "123456", 1),
		s.proof(staffMFA, "a", "other", "123456", 1), s.proof(staffMFA, "a", "id", "123457", 1),
		s.proof(staffMFA, "a", "id", "123456", 2), New(nil, key, nil).proof(staffMFA, "a", "id", "123456", 1),
	} {
		if bytes.Equal(first, other) {
			t.Error("unbound proof")
		}
	}
	if s.csrf(staff, "token") == s.csrf(customer, "token") {
		t.Error("csrf audience crossover")
	}
}

func TestUnconfigured(t *testing.T) {
	s := New(nil, nil, nil)
	if _, e := s.Challenge(context.Background(), "a@example.test"); !errors.Is(e, errConfig) {
		t.Fatal(e)
	}
	if _, e := s.Authenticate(context.Background(), customer, ""); !errors.Is(e, errConfig) {
		t.Fatal(e)
	}
}
