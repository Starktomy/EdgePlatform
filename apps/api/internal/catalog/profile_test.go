package catalog

import "testing"

func TestParseProfile(t *testing.T) {
	good := `{"protocol":"vless","link_transport":"tcp","security_mode":"tls"}`
	if _, e := ParseProfile([]byte(good)); e != nil {
		t.Fatal(e)
	}
	for _, raw := range []string{
		good + good,
		`{"protocol":"vless","link_transport":"xhttp","security_mode":"tls"}`,
		`{"protocol":"vmess","link_transport":"splithttp","security_mode":"tls"}`,
		`{"protocol":"vless","link_transport":"tcp","security_mode":"tls","decryption":"experimental"}`,
		`{"protocol":"vless","link_transport":"tcp","security_mode":"tls","engine":"external"}`,
	} {
		if _, e := ParseProfile([]byte(raw)); e == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}
