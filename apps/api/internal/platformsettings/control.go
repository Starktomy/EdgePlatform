package platformsettings

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"edge.local/platform/contracts/netpolicy"
)

const controlDomainKey = "control_domain"

// ControlDomain is a DNS name within the private machine PKI. A previous
// name is valid for handshakes only, never advertised to new machines.
type ControlDomain struct {
	Domain   string `json:"domain"`
	Previous string `json:"previous_domain"`
	Revision uint64 `json:"revision"`
}

func (c ControlDomain) Endpoints() []string {
	if c.Domain == "" {
		return []string{}
	}
	return []string{c.Domain + ":7443"}
}

func (c ControlDomain) valid() bool {
	return c.Revision > 0 && netpolicy.DNSName(c.Domain) &&
		(c.Previous == "" || c.Previous != c.Domain && netpolicy.DNSName(c.Previous))
}

func (c ControlDomain) Next(domain string, retirePrevious bool) (ControlDomain, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	next := ControlDomain{Domain: domain, Revision: c.Revision + 1}
	if retirePrevious {
		if domain != c.Domain || c.Previous == "" {
			return ControlDomain{}, ErrInvalid
		}
	} else {
		if domain == c.Domain {
			return ControlDomain{}, ErrInvalid
		}
		next.Previous = c.Domain
	}
	if !next.valid() {
		return ControlDomain{}, ErrInvalid
	}
	return next, nil
}

func (s *Service) ControlDomain(ctx context.Context) (ControlDomain, error) {
	var revision uint64
	var raw []byte
	err := s.db.QueryRowContext(ctx, `SELECT revision,ciphertext FROM platform_settings WHERE setting_key=?`, controlDomainKey).Scan(&revision, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ControlDomain{}, nil
	}
	if err != nil {
		return ControlDomain{}, err
	}
	var config ControlDomain
	if err = s.open(controlDomainKey, raw, &config); err != nil {
		return ControlDomain{}, err
	}
	if !config.valid() || revision != config.Revision {
		return ControlDomain{}, errors.New("invalid stored control domain")
	}
	return config, nil
}

// The caller validates the new certificate before publishing. Compare and
// swap the previous revision so a stale replica cannot undo a newer change.
func (s *Service) SaveControlDomain(ctx context.Context, actor []byte, config ControlDomain) error {
	if !config.valid() || len(actor) != 16 {
		return ErrInvalid
	}
	raw, err := s.seal(controlDomainKey, config)
	if err != nil {
		return err
	}
	if config.Revision == 1 {
		return s.insert(ctx, controlDomainKey, actor, raw)
	}
	return s.update(ctx, controlDomainKey, actor, config.Revision-1, raw)
}
