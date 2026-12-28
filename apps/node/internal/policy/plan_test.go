package policy

import "testing"

func TestWireGuardRequired(t *testing.T) {
	for _, c := range []struct {
		p           Plan
		want, valid bool
	}{
		{Plan{"cdn", "", true, false, 0}, false, true},
		{Plan{"proxy", "", true, false, 1}, false, false},
		{Plan{"routing", "bird", true, true, 0}, false, true},
		{Plan{"routing", "bird", true, true, 1}, true, true},
		{Plan{"routing", "bird", true, false, 1}, false, false},
		{Plan{"routing", "bird", false, false, 0}, false, true},
		{Plan{"routing", "other", true, true, 1}, false, false},
		{Plan{}, false, false},
	} {
		got, e := WireGuardRequired(c.p)
		if got != c.want || (e == nil) != c.valid {
			t.Errorf("%+v got=%t err=%v", c.p, got, e)
		}
	}
}
