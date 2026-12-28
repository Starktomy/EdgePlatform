package engine

import (
	"errors"
	"testing"

	"edge.local/platform/contracts/policy"
)

func TestSelect(t *testing.T) {
	v := Profile{Protocol: "vless", Transport: "tcp", Security: "tls", RequireAccounting: true}
	x := v
	x.Transport = "xhttp"
	h := v
	h.Protocol = "http"
	s := h
	s.Protocol = "socks5"
	b := []Build{{"unsupported", "other", []Profile{v, x}}, {"s", policy.SingBox, []Profile{v, x, s}}, {"f", policy.Forward, []Profile{h, s}}}
	closeReq := v
	closeReq.RequireDisconnect = true
	tlsChange := v
	tlsChange.Security = "reality"
	udp := s
	udp.UDP = true
	for _, c := range []struct {
		in   Profile
		want policy.Handler
	}{{v, policy.SingBox}, {x, ""}, {h, policy.Forward}, {s, policy.Forward}, {closeReq, ""}, {tlsChange, ""}, {udp, ""}, {Profile{}, ""}} {
		got, err := Select(c.in, b)
		if got.Handler != c.want || (c.want == "") != errors.Is(err, ErrUnsupported) {
			t.Errorf("%+v got=%q err=%v", c.in, got.Handler, err)
		}
	}
	if _, err := Select(v, b[:1]); !errors.Is(err, ErrUnsupported) {
		t.Fatal("an unapproved core must not be eligible")
	}
}
