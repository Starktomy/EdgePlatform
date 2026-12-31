package platformsettings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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
	Domains           []string  `json:"domains"`
	PathTemplate      string    `json:"path_template"`
	Rotation          string    `json:"rotation"`
	DisablePortalPath bool      `json:"disable_portal_path"`
	SilentErrors      bool      `json:"silent_errors"`
	Revision          uint64    `json:"revision"`
	UpdatedAt         time.Time `json:"updated_at,omitempty"`
}

type SubscriptionDeliveryInput struct {
	Domains           []string `json:"domains"`
	PathTemplate      string   `json:"path_template"`
	Rotation          string   `json:"rotation"`
	DisablePortalPath bool     `json:"disable_portal_path"`
	SilentErrors      bool     `json:"silent_errors"`
}

type persistedSubscriptionDelivery struct {
	Domains           []string `json:"domains"`
	PathTemplate      string   `json:"path_template"`
	Rotation          string   `json:"rotation"`
	DisablePortalPath bool     `json:"disable_portal_path"`
	SilentErrors      bool     `json:"silent_errors"`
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
	return persistedSubscriptionDelivery{
		Domains:           domains,
		PathTemplate:      tpl,
		Rotation:          rot,
		DisablePortalPath: in.DisablePortalPath,
		SilentErrors:      in.SilentErrors,
	}, nil
}

func validPathTemplate(tpl string) bool {
	if len(tpl) == 0 || len(tpl) > 128 || !strings.HasPrefix(tpl, "/") || strings.HasPrefix(tpl, "/api/") || tpl == "/api" {
		return false
	}
	if strings.Contains(tpl, "..") || strings.Contains(tpl, "//") || strings.ContainsAny(tpl, "?#\r\n\t \\") {
		return false
	}
	if strings.Count(tpl, "{token}") != 1 {
		return false
	}
	prefix, suffix, ok := strings.Cut(tpl, "{token}")
	if !ok {
		return false
	}
	if strings.Contains(prefix, "{") || strings.Contains(prefix, "}") || strings.Contains(suffix, "{") || strings.Contains(suffix, "}") {
		return false
	}
	// Keep {token} within a single URL path segment.
	if strings.Contains(suffix, "/") {
		return false
	}
	for _, r := range prefix + suffix {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') &&
			r != '/' && r != '.' && r != '_' && r != '-' {
			return false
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

func (c SubscriptionDelivery) ExtractToken(path string) (string, bool) {
	prefix, suffix, ok := strings.Cut(c.NormalizedPathTemplate(), "{token}")
	if !ok || !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return "", false
	}
	if len(path) <= len(prefix)+len(suffix) {
		return "", false
	}
	token := path[len(prefix) : len(path)-len(suffix)]
	if strings.ContainsAny(token, "/ \t\r\n") {
		return "", false
	}
	return token, true
}

func (c SubscriptionDelivery) RenderPath(token string) string {
	return strings.Replace(c.NormalizedPathTemplate(), "{token}", url.PathEscape(token), 1)
}

func (c SubscriptionDelivery) MatchHost(host string) bool {
	if len(c.Domains) == 0 || host == "" {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(host))
	if strings.Contains(name, ":") && !strings.HasSuffix(name, "]") {
		h, port, err := net.SplitHostPort(name)
		if err != nil || port != "443" {
			return false
		}
		name = h
	}
	return slices.Contains(c.Domains, name)
}

func (c SubscriptionDelivery) FormatURLs(token string, seed uint64) (string, []string) {
	if len(c.Domains) == 0 {
		return "", nil
	}
	path := c.RenderPath(token)
	all := make([]string, len(c.Domains))
	for i, domain := range c.Domains {
		all[i] = "https://" + domain + path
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
