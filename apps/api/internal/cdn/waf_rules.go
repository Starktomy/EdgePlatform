package cdn

import (
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
)

type WAFCondition struct {
	Kind       string `json:"kind"`
	Expression string `json:"expression"`
}
type WAFRateLimit struct {
	Requests      uint32 `json:"requests"`
	WindowSeconds uint32 `json:"window_seconds"`
}
type RuleInput struct {
	Priority   uint32         `json:"priority"`
	Kind       string         `json:"kind"`
	Expression string         `json:"expression,omitempty"`
	Action     string         `json:"action"`
	Conditions []WAFCondition `json:"conditions,omitempty"`
	RateLimit  *WAFRateLimit  `json:"rate_limit,omitempty"`
}

var (
	wafCRS     = regexp.MustCompile("^crs-v4-pl[1-4]$")
	wafCountry = regexp.MustCompile("^[A-Z]{2}$")
	wafRegion  = regexp.MustCompile("^[A-Z]{2}-[A-Z0-9]{1,3}$")
	wafMethod  = regexp.MustCompile("^[A-Z][A-Z0-9_-]{0,15}$")
)

func normalizeCondition(c WAFCondition) (WAFCondition, error) {
	c.Kind = strings.ToLower(strings.TrimSpace(c.Kind))
	x := c.Expression
	if len(x) == 0 || len(x) > 512 || !utf8.ValidString(x) || strings.IndexFunc(x, unicode.IsControl) >= 0 {
		return c, ErrInvalid
	}
	switch c.Kind {
	case "path_prefix":
		if strings.Contains(x, "*") || !validPathPolicy(x) {
			return c, ErrInvalid
		}
	case "query_pair":
		key, value, ok := strings.Cut(x, "=")
		if !ok || len(value) > 256 || !validToken(key) || strings.ContainsAny(value, "&#") {
			return c, ErrInvalid
		}
	case "header_contains":
		name, value, ok := strings.Cut(x, ":")
		name = strings.ToLower(name)
		if !ok || value == "" || len(value) > 256 || !validToken(name) {
			return c, ErrInvalid
		}
		c.Expression = name + ":" + value
	case "client_cidr":
		prefix, err := netip.ParsePrefix(x)
		if err != nil || prefix.Addr().IsMulticast() || prefix.Addr().Is4In6() || (prefix.Addr().IsUnspecified() && prefix.IsSingleIP()) {
			return c, ErrInvalid
		}
		c.Expression = prefix.Masked().String()
	case "body_size_gt", "asn":
		n, err := strconv.ParseUint(x, 10, 32)
		if err != nil || n == 0 || c.Kind == "body_size_gt" && n > 1<<30 {
			return c, ErrInvalid
		}
		c.Expression = strconv.FormatUint(n, 10)
	case "body_contains":
	case "json_pair":
		pointer, _, ok := strings.Cut(x, "=")
		if !ok || !strings.HasPrefix(pointer, "/") || strings.Count(pointer, "/") > 32 ||
			strings.Contains(strings.NewReplacer("~0", "", "~1", "").Replace(pointer), "~") {
			return c, ErrInvalid
		}
	case "managed":
		if x != "sqli-v1" && x != "xss-v1" && !wafCRS.MatchString(x) {
			return c, ErrInvalid
		}
	case "bot":
		if x != "automated" && x != "crawler" && x != "missing" {
			return c, ErrInvalid
		}
	case "method", "country", "region":
		c.Expression = strings.ToUpper(x)
		pattern := map[string]*regexp.Regexp{"method": wafMethod, "country": wafCountry, "region": wafRegion}[c.Kind]
		if !pattern.MatchString(c.Expression) {
			return c, ErrInvalid
		}
	default:
		return c, ErrInvalid
	}
	return c, nil
}

func normalizeWAFRules(input []RuleInput) ([]RuleInput, error) {
	if len(input) == 0 || len(input) > maxWAFRules {
		return nil, ErrInvalid
	}
	out := make([]RuleInput, 0, len(input))
	priorities := make(map[uint32]bool, len(input))
	total := 0
	for _, rule := range input {
		rule.Action = strings.ToLower(strings.TrimSpace(rule.Action))
		rule.Kind = strings.ToLower(strings.TrimSpace(rule.Kind))
		if rule.Priority > 1_000_000 || priorities[rule.Priority] ||
			(rule.Action != "block" && rule.Action != "log" && rule.Action != "challenge") {
			return nil, ErrInvalid
		}
		priorities[rule.Priority] = true
		if limit := rule.RateLimit; limit != nil && (limit.Requests < 1 || limit.Requests > 1_000_000 || limit.WindowSeconds < 1 || limit.WindowSeconds > 3600) {
			return nil, ErrInvalid
		}
		if rule.Kind == "all" || rule.Kind == "any" {
			if rule.Expression != "" || len(rule.Conditions) < 2 || len(rule.Conditions) > 8 {
				return nil, ErrInvalid
			}
			list := make([]WAFCondition, 0, len(rule.Conditions))
			for _, condition := range rule.Conditions {
				if strings.EqualFold(strings.TrimSpace(condition.Kind), "managed") && wafCRS.MatchString(condition.Expression) {
					return nil, ErrInvalid
				}
				leaf, err := normalizeCondition(condition)
				if err != nil {
					return nil, err
				}
				list = append(list, leaf)
			}
			rule.Conditions = list
			total += len(list)
		} else {
			if len(rule.Conditions) != 0 {
				return nil, ErrInvalid
			}
			leaf, err := normalizeCondition(WAFCondition{rule.Kind, rule.Expression})
			if err != nil {
				return nil, err
			}
			rule.Expression = leaf.Expression
			total++
		}
		if total > 256 {
			return nil, ErrInvalid
		}
		out = append(out, rule)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	for i, rule := range out {
		if rule.Kind == "managed" && wafCRS.MatchString(rule.Expression) && (i != len(out)-1 || rule.Action == "challenge" || rule.RateLimit != nil) {
			return nil, ErrInvalid
		}
	}
	return out, nil
}

// An old worker must reject a threshold instead of applying a blanket block.
// Wrapping a rate-limited leaf in ALL makes that an unknown kind on old workers.
func compileWAFRules(mode string, rules []RuleInput) (*artifact.WAFPolicy, error) {
	if mode != "enforce" && mode != "observe" {
		return nil, ErrInvalid
	}
	normalized, err := normalizeWAFRules(rules)
	if err != nil {
		return nil, err
	}
	policy := &artifact.WAFPolicy{Mode: mode, ReportHits: true}
	for _, r := range normalized {
		w := &artifact.WAFRule{Priority: r.Priority, Expression: r.Expression,
			Kind:   artifact.WAFRule_Kind(artifact.WAFRule_Kind_value[strings.ToUpper(r.Kind)]),
			Action: artifact.WAFRule_Action(artifact.WAFRule_Action_value[strings.ToUpper(r.Action)])}
		if w.Kind == 0 || w.Action == 0 {
			return nil, ErrInvalid
		}
		if r.RateLimit != nil {
			w.Requests, w.WindowSeconds = r.RateLimit.Requests, r.RateLimit.WindowSeconds
			if len(r.Conditions) == 0 {
				r.Conditions = []WAFCondition{{r.Kind, r.Expression}}
				w.Kind, w.Expression = artifact.WAFRule_ALL, ""
			}
		}
		for _, c := range r.Conditions {
			kind := artifact.WAFRule_Kind(artifact.WAFRule_Kind_value[strings.ToUpper(c.Kind)])
			if kind == 0 {
				return nil, ErrInvalid
			}
			w.Conditions = append(w.Conditions, &artifact.WAFCondition{Kind: kind, Expression: c.Expression})
		}
		policy.Rules = append(policy.Rules, w)
	}
	return policy, nil
}
