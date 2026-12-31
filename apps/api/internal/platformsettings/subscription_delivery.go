package platformsettings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"edge.local/platform/contracts/netpolicy"
)

const (
	subscriptionDeliveryKey        = "subscription_delivery"
	DefaultSubscriptionPathTemplate = "/s/{token}"
)

type SubscriptionDelivery struct {
	Domains           []string          `json:"domains"`
	DomainTemplates   map[string]string `json:"domain_templates,omitempty"`
	PathTemplate      string            `json:"path_template"`
	Rotation          string            `json:"rotation"`
	DisablePortalPath bool              `json:"disable_portal_path"`
	SilentErrors      bool              `json:"silent_errors"`
	Revision          uint64            `json:"revision"`
	UpdatedAt         time.Time         `json:"updated_at,omitempty"`
}

type SubscriptionDeliveryInput struct {
	Domains           []string          `json:"domains"`
	DomainTemplates   map[string]string `json:"domain_templates,omitempty"`
	PathTemplate      string            `json:"path_template"`
	Rotation          string            `json:"rotation"`
	DisablePortalPath bool              `json:"disable_portal_path"`
	SilentErrors      bool              `json:"silent_errors"`
}

type persistedSubscriptionDelivery struct {
	Domains           []string          `json:"domains"`
	DomainTemplates   map[string]string `json:"domain_templates,omitempty"`
	PathTemplate      string            `json:"path_template"`
	Rotation          string            `json:"rotation"`
	DisablePortalPath bool              `json:"disable_portal_path"`
	SilentErrors      bool              `json:"silent_errors"`
}

func defaultSubscriptionDelivery() SubscriptionDelivery {
	return SubscriptionDelivery{
		Domains:      []string{},
		PathTemplate: DefaultSubscriptionPathTemplate,
		Rotation:     "round_robin",
	}
}

func normalizeSubscriptionDeliveryInput(in SubscriptionDeliveryInput) (persistedSubscriptionDelivery, error) {
	if len(in.Domains) > 20 {
		return persistedSubscriptionDelivery{}, ErrInvalid
	}
	seen := make(map[string]bool, len(in.Domains))
	domains := make([]string, 0, len(in.Domains))
	for _, raw := range in.Domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" {
			continue
		}
		if !netpolicy.DNSName(d) || seen[d] {
			return persistedSubscriptionDelivery{}, ErrInvalid
		}
		seen[d] = true
		domains = append(domains, d)
	}
	tpl := strings.TrimSpace(in.PathTemplate)
	if tpl == "" {
		tpl = DefaultSubscriptionPathTemplate
	}
	if !validPathTemplate(tpl) {
		return persistedSubscriptionDelivery{}, ErrInvalid
	}
	rot := strings.ToLower(strings.TrimSpace(in.Rotation))
	if rot == "" {
		rot = "round_robin"
	}
	if rot != "round_robin" && rot != "primary" {
		return persistedSubscriptionDelivery{}, ErrInvalid
	}
	if in.DisablePortalPath && len(domains) == 0 {
		return persistedSubscriptionDelivery{}, ErrInvalid
	}
	var domainTemplates map[string]string
	if len(in.DomainTemplates) > 0 {
		domainTemplates = make(map[string]string, len(in.DomainTemplates))
		for rawKey, rawVal := range in.DomainTemplates {
			k := strings.ToLower(strings.TrimSpace(rawKey))
			if k == "" || !seen[k] {
				return persistedSubscriptionDelivery{}, ErrInvalid
			}
			if _, dup := domainTemplates[k]; dup {
				return persistedSubscriptionDelivery{}, ErrInvalid
			}
			v := strings.TrimSpace(rawVal)
			if v == "" {
				continue
			}
			if !validPathTemplate(v) {
				return persistedSubscriptionDelivery{}, ErrInvalid
			}
			domainTemplates[k] = v
		}
		if len(domainTemplates) == 0 {
			domainTemplates = nil
		}
	}
	return persistedSubscriptionDelivery{
		Domains:           domains,
		DomainTemplates:   domainTemplates,
		PathTemplate:      tpl,
		Rotation:          rot,
		DisablePortalPath: in.DisablePortalPath,
		SilentErrors:      in.SilentErrors,
	}, nil
}

func isTemplateLiteralChar(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
		r == '.' || r == '_' || r == '-'
}

func validTemplateAtom(atom string) bool {
	if atom == "" {
		return false
	}
	hasT1 := strings.Contains(atom, "{t1}")
	hasT2 := strings.Contains(atom, "{t2}")
	if hasT1 && hasT2 {
		i1 := strings.Index(atom, "{t1}")
		i2 := strings.Index(atom, "{t2}")
		var between string
		if i1 < i2 {
			between = atom[i1+len("{t1}") : i2]
		} else {
			between = atom[i2+len("{t2}") : i1]
		}
		// Base64URL tokens contain '-' and '_', so '.' is required to separate
		// two halves inside the same path segment or query value unambiguously.
		if !strings.Contains(between, ".") {
			return false
		}
	}
	stripped := atom
	for _, ph := range []string{"{token}", "{t1}", "{t2}"} {
		stripped = strings.ReplaceAll(stripped, ph, "")
	}
	if strings.ContainsAny(stripped, "{}") {
		return false
	}
	for _, r := range stripped {
		if !isTemplateLiteralChar(r) {
			return false
		}
	}
	return true
}

func validPathTemplate(tpl string) bool {
	if len(tpl) < 8 || len(tpl) > 128 || !strings.HasPrefix(tpl, "/") {
		return false
	}
	if strings.Contains(tpl, "..") || strings.Contains(tpl, "//") || strings.ContainsAny(tpl, "#%\r\n\t \\") {
		return false
	}
	if strings.Count(tpl, "?") > 1 {
		return false
	}
	tokenCount := strings.Count(tpl, "{token}")
	t1Count := strings.Count(tpl, "{t1}")
	t2Count := strings.Count(tpl, "{t2}")
	singleMode := tokenCount == 1 && t1Count == 0 && t2Count == 0
	splitMode := tokenCount == 0 && t1Count == 1 && t2Count == 1
	if !singleMode && !splitMode {
		return false
	}
	pathTpl, queryTpl, hasQuery := strings.Cut(tpl, "?")
	if pathTpl == "/api" || strings.HasPrefix(pathTpl, "/api/") {
		return false
	}
	segments := strings.Split(pathTpl[1:], "/")
	for _, seg := range segments {
		if !validTemplateAtom(seg) {
			return false
		}
	}
	if hasQuery {
		if queryTpl == "" {
			return false
		}
		pairs := strings.Split(queryTpl, "&")
		if len(pairs) == 0 || len(pairs) > 8 {
			return false
		}
		seenKeys := make(map[string]bool, len(pairs))
		for _, pair := range pairs {
			key, val, ok := strings.Cut(pair, "=")
			if !ok || key == "" || val == "" || seenKeys[key] {
				return false
			}
			for _, r := range key {
				if !isTemplateLiteralChar(r) {
					return false
				}
			}
			seenKeys[key] = true
			if !validTemplateAtom(val) {
				return false
			}
		}
	}
	return true
}

func (c SubscriptionDelivery) NormalizedPathTemplate() string {
	if c.PathTemplate == "" {
		return DefaultSubscriptionPathTemplate
	}
	return c.PathTemplate
}

func normalizeHost(host string) (string, bool) {
	if host == "" {
		return "", false
	}
	name := strings.ToLower(strings.TrimSpace(host))
	if strings.Contains(name, ":") && !strings.HasSuffix(name, "]") {
		h, port, err := net.SplitHostPort(name)
		if err != nil || port != "443" {
			return "", false
		}
		name = h
	}
	return name, name != ""
}

func (c SubscriptionDelivery) TemplateForHost(host string) string {
	if norm, ok := normalizeHost(host); ok && len(c.DomainTemplates) > 0 {
		if tpl := c.DomainTemplates[norm]; tpl != "" {
			return tpl
		}
	}
	return c.NormalizedPathTemplate()
}

func splitSubscriptionToken(token string) (string, string) {
	mid := len(token) / 2
	return token[:mid], token[mid:]
}

func renderTemplate(tpl, token string) string {
	if strings.Contains(tpl, "{token}") {
		return strings.Replace(tpl, "{token}", url.PathEscape(token), 1)
	}
	t1, t2 := splitSubscriptionToken(token)
	r := strings.Replace(tpl, "{t1}", url.PathEscape(t1), 1)
	return strings.Replace(r, "{t2}", url.PathEscape(t2), 1)
}

func isTokenChars(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_') {
			return false
		}
	}
	return true
}

func extractAtom(atomTpl, actual string) (tok, t1, t2 string, ok bool) {
	hasTok := strings.Contains(atomTpl, "{token}")
	hasT1 := strings.Contains(atomTpl, "{t1}")
	hasT2 := strings.Contains(atomTpl, "{t2}")
	switch {
	case !hasTok && !hasT1 && !hasT2:
		return "", "", "", actual == atomTpl
	case hasT1 && hasT2:
		i1 := strings.Index(atomTpl, "{t1}")
		i2 := strings.Index(atomTpl, "{t2}")
		firstPH, secondPH := "{t1}", "{t2}"
		firstIdx, secondIdx := i1, i2
		if i2 < i1 {
			firstPH, secondPH = "{t2}", "{t1}"
			firstIdx, secondIdx = i2, i1
		}
		prefix := atomTpl[:firstIdx]
		sep := atomTpl[firstIdx+len(firstPH) : secondIdx]
		suffix := atomTpl[secondIdx+len(secondPH):]
		if !strings.HasPrefix(actual, prefix) || !strings.HasSuffix(actual, suffix) || len(actual) < len(prefix)+len(suffix)+len(sep)+2 {
			return "", "", "", false
		}
		mid := actual[len(prefix) : len(actual)-len(suffix)]
		a, b, found := strings.Cut(mid, sep)
		if !found || !isTokenChars(a) || !isTokenChars(b) {
			return "", "", "", false
		}
		if firstPH == "{t1}" {
			return "", a, b, true
		}
		return "", b, a, true
	default:
		ph := "{token}"
		if hasT1 {
			ph = "{t1}"
		} else if hasT2 {
			ph = "{t2}"
		}
		prefix, suffix, _ := strings.Cut(atomTpl, ph)
		if !strings.HasPrefix(actual, prefix) || !strings.HasSuffix(actual, suffix) || len(actual) <= len(prefix)+len(suffix) {
			return "", "", "", false
		}
		val := actual[len(prefix) : len(actual)-len(suffix)]
		if !isTokenChars(val) {
			return "", "", "", false
		}
		switch ph {
		case "{token}":
			return val, "", "", true
		case "{t1}":
			return "", val, "", true
		default:
			return "", "", val, true
		}
	}
}

func extractFromTemplate(tpl string, u *url.URL) (string, bool) {
	if u == nil {
		return "", false
	}
	pathTpl, queryTpl, hasQuery := strings.Cut(tpl, "?")
	if !strings.HasPrefix(u.Path, "/") {
		return "", false
	}
	tplSegs := strings.Split(pathTpl[1:], "/")
	actualSegs := strings.Split(u.Path[1:], "/")
	if len(tplSegs) != len(actualSegs) {
		return "", false
	}
	var tok, t1, t2 string
	collect := func(aTok, aT1, aT2 string) {
		if aTok != "" {
			tok = aTok
		}
		if aT1 != "" {
			t1 = aT1
		}
		if aT2 != "" {
			t2 = aT2
		}
	}
	for i := range tplSegs {
		aTok, aT1, aT2, ok := extractAtom(tplSegs[i], actualSegs[i])
		if !ok {
			return "", false
		}
		collect(aTok, aT1, aT2)
	}
	if hasQuery {
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return "", false
		}
		for _, pair := range strings.Split(queryTpl, "&") {
			key, valTpl, _ := strings.Cut(pair, "=")
			vals := q[key]
			if len(vals) != 1 {
				return "", false
			}
			aTok, aT1, aT2, ok := extractAtom(valTpl, vals[0])
			if !ok {
				return "", false
			}
			collect(aTok, aT1, aT2)
		}
	}
	if strings.Contains(tpl, "{token}") {
		return tok, tok != ""
	}
	return t1 + t2, t1 != "" && t2 != ""
}

func (c SubscriptionDelivery) ExtractToken(rawPath string) (string, bool) {
	p, q, _ := strings.Cut(rawPath, "?")
	return extractFromTemplate(c.NormalizedPathTemplate(), &url.URL{Path: p, RawQuery: q})
}

func (c SubscriptionDelivery) ExtractTokenForHost(host string, u *url.URL) (string, bool) {
	return extractFromTemplate(c.TemplateForHost(host), u)
}

func (c SubscriptionDelivery) RenderPath(token string) string {
	return renderTemplate(c.NormalizedPathTemplate(), token)
}

func (c SubscriptionDelivery) RenderPathForHost(host, token string) string {
	return renderTemplate(c.TemplateForHost(host), token)
}

func (c SubscriptionDelivery) MatchHost(host string) bool {
	if len(c.Domains) == 0 {
		return false
	}
	name, ok := normalizeHost(host)
	return ok && slices.Contains(c.Domains, name)
}

func (c SubscriptionDelivery) FormatURLs(token string, seed uint64) (string, []string) {
	if len(c.Domains) == 0 {
		return "", nil
	}
	all := make([]string, len(c.Domains))
	for i, domain := range c.Domains {
		all[i] = "https://" + domain + c.RenderPathForHost(domain, token)
	}
	if c.Rotation != "primary" && len(all) > 1 {
		shift := int(seed % uint64(len(all)))
		if shift > 0 {
			rotated := make([]string, len(all))
			copy(rotated, all[shift:])
			copy(rotated[len(all)-shift:], all[:shift])
			all = rotated
		}
	}
	return all[0], all
}

func (s *Service) SubscriptionDelivery(ctx context.Context) (SubscriptionDelivery, error) {
	var revision uint64
	var raw []byte
	var updated time.Time
	err := s.db.QueryRowContext(ctx, `SELECT revision,ciphertext,updated_at
 FROM platform_settings WHERE setting_key=?`, subscriptionDeliveryKey).Scan(&revision, &raw, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultSubscriptionDelivery(), nil
	}
	if err != nil {
		return SubscriptionDelivery{}, fmt.Errorf("read subscription delivery setting: %w", err)
	}
	var stored persistedSubscriptionDelivery
	if err = s.open(subscriptionDeliveryKey, raw, &stored); err != nil {
		return SubscriptionDelivery{}, err
	}
	normalized, err := normalizeSubscriptionDeliveryInput(SubscriptionDeliveryInput(stored))
	if err != nil {
		return SubscriptionDelivery{}, errors.New("stored subscription delivery setting is invalid")
	}
	return SubscriptionDelivery{
		Domains:           normalized.Domains,
		DomainTemplates:   maps.Clone(normalized.DomainTemplates),
		PathTemplate:      normalized.PathTemplate,
		Rotation:          normalized.Rotation,
		DisablePortalPath: normalized.DisablePortalPath,
		SilentErrors:      normalized.SilentErrors,
		Revision:          revision,
		UpdatedAt:         updated,
	}, nil
}

func (s *Service) SetSubscriptionDelivery(ctx context.Context, actor []byte, expected uint64, input SubscriptionDeliveryInput) (SubscriptionDelivery, error) {
	if len(actor) != 16 {
		return SubscriptionDelivery{}, ErrInvalid
	}
	normalized, err := normalizeSubscriptionDeliveryInput(input)
	if err != nil {
		return SubscriptionDelivery{}, err
	}
	current, err := s.SubscriptionDelivery(ctx)
	if err != nil {
		return SubscriptionDelivery{}, err
	}
	if current.Revision != expected {
		return SubscriptionDelivery{}, ErrRevision
	}
	sealed, err := s.seal(subscriptionDeliveryKey, normalized)
	if err != nil {
		return SubscriptionDelivery{}, err
	}
	if expected == 0 {
		err = s.insert(ctx, subscriptionDeliveryKey, actor, sealed)
	} else {
		err = s.update(ctx, subscriptionDeliveryKey, actor, expected, sealed)
	}
	if err != nil {
		return SubscriptionDelivery{}, err
	}
	return s.SubscriptionDelivery(ctx)
}
