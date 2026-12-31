package platformsettings

import (
	"bytes"
	"net/url"
	"slices"
	"testing"
)

func TestSubscriptionDeliveryValidationAndTemplates(t *testing.T) {
	valid, err := normalizeSubscriptionDeliveryInput(SubscriptionDeliveryInput{
		Domains:           []string{" Sub1.Example.Test ", "sub2.example.test"},
		PathTemplate:      "/assets/v2/cfg-{token}-r1.json",
		Rotation:          "round_robin",
		DisablePortalPath: true,
		SilentErrors:      true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !slices.Equal(valid.Domains, []string{"sub1.example.test", "sub2.example.test"}) {
		t.Fatalf("domains = %v", valid.Domains)
	}

	cfg := SubscriptionDelivery{
		Domains:      valid.Domains,
		PathTemplate: valid.PathTemplate,
		Rotation:     valid.Rotation,
	}
	token := "abcdefghijklmnopqrstuvwxyz0123456789_-ABCDE"
	rendered := cfg.RenderPath(token)
	if rendered != "/assets/v2/cfg-"+token+"-r1.json" {
		t.Fatalf("rendered path = %q", rendered)
	}
	gotToken, ok := cfg.ExtractToken(rendered)
	if !ok || gotToken != token {
		t.Fatalf("ExtractToken = (%q, %v)", gotToken, ok)
	}
	if _, ok := cfg.ExtractToken("/s/" + token); ok {
		t.Fatal("matched legacy /s/ path under custom template")
	}
	if !cfg.MatchHost("SUB1.EXAMPLE.TEST") || !cfg.MatchHost("sub2.example.test:443") || cfg.MatchHost("sub1.example.test:8443") || cfg.MatchHost("portal.example.test") {
		t.Fatal("MatchHost mismatch")
	}

	primary0, list0 := cfg.FormatURLs(token, 0)
	primary1, list1 := cfg.FormatURLs(token, 1)
	if primary0 != "https://sub1.example.test"+rendered || primary1 != "https://sub2.example.test"+rendered {
		t.Fatalf("round_robin rotation failed: %q, %q", primary0, primary1)
	}
	if len(list0) != 2 || len(list1) != 2 || list1[1] != primary0 {
		t.Fatalf("unexpected backup list: %v / %v", list0, list1)
	}

	cfg.Rotation = "primary"
	pFixed, _ := cfg.FormatURLs(token, 1)
	if pFixed != primary0 {
		t.Fatalf("primary mode rotated: %q", pFixed)
	}

	for _, bad := range []SubscriptionDeliveryInput{
		{Domains: []string{"http://sub.example.test"}, PathTemplate: "/s/{token}"},
		{Domains: []string{"sub.example.test", "sub.example.test"}, PathTemplate: "/s/{token}"},
		{Domains: []string{}, DisablePortalPath: true, PathTemplate: "/s/{token}"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/api/v1/{token}"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/api/public?v={token}"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/{token}/{token}"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/no-token.json"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/{token}#frag"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/../{token}"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/{t1}/only"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/{token}/{t1}"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/{t1}-{t2}.json"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/app.json?v="},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/app.json?v={token}&v=1"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/s/{token}", Rotation: "random"},
		{
			Domains:         []string{"sub.example.test"},
			PathTemplate:    "/s/{token}",
			DomainTemplates: map[string]string{"other.example.test": "/assets/{token}.json"},
		},
		{
			Domains:         []string{"sub.example.test"},
			PathTemplate:    "/s/{token}",
			DomainTemplates: map[string]string{"sub.example.test": "/assets/{t1}-{t2}.json"},
		},
	} {
		if _, err := normalizeSubscriptionDeliveryInput(bad); err == nil {
			t.Fatalf("accepted invalid input %+v", bad)
		}
	}
}

func TestPerDomainAndSplitTemplates(t *testing.T) {
	valid, err := normalizeSubscriptionDeliveryInput(SubscriptionDeliveryInput{
		Domains: []string{"cdn1.example.test", "feed2.example.test", "static3.example.test"},
		DomainTemplates: map[string]string{
			"CDN1.EXAMPLE.TEST":  "/pkg/2026/{t1}/{t2}/manifest.json",
			"feed2.example.test": "/assets/v2/app.json?v={token}&fmt=1",
		},
		PathTemplate: "/releases/{t1}.{t2}.json?k=v2",
		Rotation:     "round_robin",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cfg := SubscriptionDelivery{
		Domains:         valid.Domains,
		DomainTemplates: valid.DomainTemplates,
		PathTemplate:    valid.PathTemplate,
		Rotation:        valid.Rotation,
	}
	token := "abcdefghijklmnopqrstuvwxyz0123456789_-ABCDE"
	t1, t2 := token[:21], token[21:]

	primary0, all0 := cfg.FormatURLs(token, 0)
	want0 := "https://cdn1.example.test/pkg/2026/" + t1 + "/" + t2 + "/manifest.json"
	want1 := "https://feed2.example.test/assets/v2/app.json?v=" + token + "&fmt=1"
	want2 := "https://static3.example.test/releases/" + t1 + "." + t2 + ".json?k=v2"
	if primary0 != want0 || !slices.Equal(all0, []string{want0, want1, want2}) {
		t.Fatalf("FormatURLs = (%q, %v)", primary0, all0)
	}
	for _, rawURL := range all0 {
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := cfg.ExtractTokenForHost(u.Host, u)
		if !ok || got != token {
			t.Fatalf("ExtractTokenForHost(%q) = (%q, %v)", rawURL, got, ok)
		}
	}
	// Cross-domain template must not match.
	uCross, _ := url.Parse("https://cdn1.example.test/assets/v2/app.json?v=" + token + "&fmt=1")
	if _, ok := cfg.ExtractTokenForHost(uCross.Host, uCross); ok {
		t.Fatal("matched feed2 template on cdn1 host")
	}
	// Reversed query parameter order works; wrong static query value or duplicate key fails.
	uRev, _ := url.Parse("https://feed2.example.test/assets/v2/app.json?fmt=1&v=" + token)
	if got, ok := cfg.ExtractTokenForHost(uRev.Host, uRev); !ok || got != token {
		t.Fatalf("reversed query ExtractTokenForHost = (%q, %v)", got, ok)
	}
	for _, badURL := range []string{
		"https://feed2.example.test/assets/v2/app.json?v=" + token + "&fmt=2",
		"https://feed2.example.test/assets/v2/app.json?v=" + token + "&v=" + token + "&fmt=1",
	} {
		uBad, _ := url.Parse(badURL)
		if _, ok := cfg.ExtractTokenForHost(uBad.Host, uBad); ok {
			t.Fatalf("accepted invalid query URL %s", badURL)
		}
	}
}

func TestSubscriptionDeliverySealedEnvelope(t *testing.T) {
	service := &Service{key: bytes.Repeat([]byte{0x24}, 32)}
	want := persistedSubscriptionDelivery{
		Domains:           []string{"sub1.example.test"},
		DomainTemplates:   map[string]string{"sub1.example.test": "/pkg/2026/{t1}/{t2}/manifest.json"},
		PathTemplate:      "/assets/v2/{token}.json",
		Rotation:          "round_robin",
		DisablePortalPath: true,
		SilentErrors:      true,
	}
	sealed, err := service.seal(subscriptionDeliveryKey, want)
	if err != nil {
		t.Fatal(err)
	}
	var got persistedSubscriptionDelivery
	if err = service.open(subscriptionDeliveryKey, sealed, &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Domains, want.Domains) || got.PathTemplate != want.PathTemplate ||
		got.DomainTemplates["sub1.example.test"] != want.DomainTemplates["sub1.example.test"] || !got.SilentErrors {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}
