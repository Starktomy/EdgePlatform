package fleet

import (
	"strings"
	"testing"
	"time"
)

func TestDiscoveryTokenInputValidation(t *testing.T) {
	s := &Service{}
	ctx := t.Context()
	actor := strings.Repeat("a", 32)
	reqID := strings.Repeat("b", 32)
	future := time.Now().Add(time.Hour)

	for _, prefix := range []string{"", "Edge", "-edge", "edge_01", strings.Repeat("a", 49)} {
		if _, _, err := s.CreateDiscoveryToken(ctx, actor, "k1", reqID, DiscoveryTokenInput{
			NamePrefix: prefix, FaultDomain: "hk-a", MaxUses: 5, ExpiresAt: future,
		}); err != ErrInvalid {
			t.Errorf("prefix %q: got err=%v, want ErrInvalid", prefix, err)
		}
	}
	for _, maxUses := range []uint32{0, 101} {
		if _, _, err := s.CreateDiscoveryToken(ctx, actor, "k2", reqID, DiscoveryTokenInput{
			NamePrefix: "edge", FaultDomain: "hk-a", MaxUses: maxUses, ExpiresAt: future,
		}); err != ErrInvalid {
			t.Errorf("maxUses %d: got err=%v, want ErrInvalid", maxUses, err)
		}
	}
	for _, exp := range []time.Time{time.Now().Add(-time.Minute), time.Now().Add(25 * time.Hour)} {
		if _, _, err := s.CreateDiscoveryToken(ctx, actor, "k3", reqID, DiscoveryTokenInput{
			NamePrefix: "edge", FaultDomain: "hk-a", MaxUses: 5, ExpiresAt: exp,
		}); err != ErrInvalid {
			t.Errorf("expires %v: got err=%v, want ErrInvalid", exp, err)
		}
	}
	if err := s.RevokeDiscoveryToken(ctx, actor, "k4", reqID, "not-hex"); err != ErrInvalid {
		t.Errorf("invalid token ID: got %v, want ErrInvalid", err)
	}
}
