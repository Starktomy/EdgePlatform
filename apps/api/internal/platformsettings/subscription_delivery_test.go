package platformsettings

import (
	"bytes"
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
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/{token}/{token}"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/no-token.json"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/{token}?x=1"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/../{token}"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/assets/{token}/sub"},
		{Domains: []string{"sub.example.test"}, PathTemplate: "/s/{token}", Rotation: "random"},
	} {
		if _, err := normalizeSubscriptionDeliveryInput(bad); err == nil {
			t.Fatalf("accepted invalid input %+v", bad)
		}
	}
}

func TestSubscriptionDeliverySealedEnvelope(t *testing.T) {
	service := &Service{key: bytes.Repeat([]byte{0x24}, 32)}
	want := persistedSubscriptionDelivery{
		Domains:           []string{"sub1.example.test"},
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
	if !slices.Equal(got.Domains, want.Domains) || got.PathTemplate != want.PathTemplate || !got.SilentErrors {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}
