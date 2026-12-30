package cdn

import (
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"testing"
)

func TestWAFAdvancedRuleCompilation(t *testing.T) {
	rules := []RuleInput{
		{Priority: 20, Kind: "all", Action: "challenge", Conditions: []WAFCondition{{"method", "get"}, {"bot", "automated"}}},
		{Priority: 10, Kind: "path_prefix", Expression: "/login", Action: "block", RateLimit: &WAFRateLimit{3, 10}},
		{Priority: 30, Kind: "any", Action: "log", Conditions: []WAFCondition{{"country", "us"}, {"region", "us-ca"}, {"asn", "0042"}, {"managed", "sqli-v1"}, {"managed", "xss-v1"}, {"json_pair", "/a~1b/name=demo"}, {"body_contains", "marker"}}},
	}
	policy, err := compileWAFRules("observe", rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Rules) != 3 || !policy.ReportHits || policy.Rules[0].Kind != artifact.WAFRule_ALL || policy.Rules[0].Requests != 3 || policy.Rules[0].WindowSeconds != 10 || policy.Rules[0].Conditions[0].Expression != "/login" || policy.Rules[1].Action != artifact.WAFRule_CHALLENGE || policy.Rules[1].Conditions[0].Expression != "GET" || policy.Rules[2].Conditions[2].Expression != "42" || policy.Rules[2].Kind != artifact.WAFRule_ANY {
		t.Fatal(policy)
	}
}

func TestWAFNetworkPrefixRecompilesAfterCanonicalization(t *testing.T) {
	// Legacy policies stored the masked address, including networks that start at zero.
	for _, network := range []string{"0.0.0.0/0", "::/1", "0.0.0.0/8"} {
		if _, err := compileWAFRules("observe", []RuleInput{{Kind: "client_cidr", Expression: network, Action: "log"}}); err != nil {
			t.Fatalf("%s: %v", network, err)
		}
	}
}

func TestWAFAdvancedRuleBounds(t *testing.T) {
	for _, r := range []RuleInput{
		{Kind: "all"}, {Kind: "any", Conditions: []WAFCondition{{"bot", "crawler"}}},
		{Kind: "all", Conditions: []WAFCondition{{"bot", "missing"}, {"all", "nested"}}},
		{Kind: "any", Expression: "unexpected", Conditions: []WAFCondition{{"country", "GB"}, {"country", "US"}}},
		{Kind: "country", Expression: "United States"}, {Kind: "region", Expression: "CA"}, {Kind: "asn", Expression: "4294967296"},
		{Kind: "bot", Expression: "implicit"}, {Kind: "managed", Expression: "latest"}, {Kind: "json_pair", Expression: "/bad~2=1"},
		{Kind: "method", Expression: "GET", RateLimit: &WAFRateLimit{0, 1}},
		{Kind: "method", Expression: "GET", RateLimit: &WAFRateLimit{1, 3601}},
		{Kind: "method", Expression: "GET", Conditions: []WAFCondition{{"country", "GB"}}},
	} {
		r.Action = "block"
		if _, err := normalizeWAFRules([]RuleInput{r}); err == nil {
			t.Fatalf("accepted %+v", r)
		}
	}
}

func TestWAFCRSBoundaries(t *testing.T) {
	good := RuleInput{Kind: "managed", Expression: "crs-v4-pl1", Action: "block", Priority: 10}
	if _, err := compileWAFRules("enforce", []RuleInput{good}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []RuleInput{
		{Kind: "managed", Expression: "crs-v4-pl5", Action: "log"},
		{Kind: "managed", Expression: good.Expression, Action: "challenge"},
		{Kind: "managed", Expression: good.Expression, Action: "block", RateLimit: &WAFRateLimit{1, 1}},
		{Kind: "all", Action: "log", Conditions: []WAFCondition{{"managed", good.Expression}, {"method", "GET"}}},
	} {
		if _, err := compileWAFRules("observe", []RuleInput{bad}); err == nil {
			t.Fatal("unsafe CRS combination")
		}
	}
	if _, err := compileWAFRules("observe", []RuleInput{good, {Priority: 20, Kind: "method", Expression: "GET", Action: "log"}}); err == nil {
		t.Fatal("nonterminal CRS")
	}
}
