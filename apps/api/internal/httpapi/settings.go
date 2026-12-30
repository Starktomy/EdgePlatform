package httpapi

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"

	"edge.local/platform/apps/api/internal/platformsettings"
)

func settingsStaff(fn operation) operation {
	return func(r *request) (any, error) {
		if !slices.Contains(r.principal.Roles, "superadmin") {
			return nil, forbidden
		}
		return fn(r)
	}
}

func (s *server) smtpSettings(r *request) (any, error) {
	view, err := s.Settings.SMTP(r.Context())
	if err == nil {
		r.w.Header().Set("ETag", revisionTag(view.Revision))
	}
	return view, err
}

func (s *server) updateSMTPSettings(r *request) (any, error) {
	expected, err := requiredRevision(r, platformsettings.ErrRevision)
	if err != nil {
		return nil, err
	}
	var input platformsettings.SMTPInput
	if err = decode(r, &input); err != nil {
		return nil, err
	}
	actor, err := hex.DecodeString(r.principal.ID)
	if err != nil || len(actor) != 16 {
		return nil, invalid
	}
	view, err := s.Settings.SetSMTP(r.Context(), actor, r.principal.Email, expected, input)
	if err == nil {
		r.w.Header().Set("ETag", revisionTag(view.Revision))
	}
	return view, err
}

// setupSMTP is confined to an unconfigured database. It never issues a
// session or returns the relay, even when setup succeeds.
func (s *server) setupSMTP(r *request) (any, error) {
	var input struct {
		Email    string                     `json:"email"`
		Password string                     `json:"password"`
		Code     string                     `json:"code"`
		SMTP     platformsettings.SMTPInput `json:"smtp"`
	}
	if err := decode(r, &input); err != nil {
		return nil, err
	}
	if _, err := s.Settings.SMTP(r.Context()); err == nil {
		return nil, forbidden
	} else if !errors.Is(err, platformsettings.ErrNotConfigured) {
		return nil, err
	}
	admin, err := s.Identity.VerifySMTPSetup(r.Context(), input.Email, input.Password, input.Code)
	if err != nil {
		return nil, err
	}
	actor, err := hex.DecodeString(admin.ID)
	if err != nil {
		return nil, invalid
	}
	if _, err = s.Settings.SetSMTP(r.Context(), actor, admin.Email, 0, input.SMTP); err != nil {
		return nil, err
	}
	return map[string]bool{"configured": true}, nil
}

// ControlSettings is implemented by each replica's live certificate manager.
// Explicitly configured HA deployments expose their endpoints read-only.
type ControlSettings interface {
	Current() platformsettings.ControlDomain
	Save(context.Context, []byte, uint64, string, bool) (platformsettings.ControlDomain, error)
	AlpineInstaller(platformsettings.ControlDomain) string
}

type controlView struct {
	platformsettings.ControlDomain
	Managed   bool     `json:"managed"`
	Endpoints []string `json:"endpoints"`
	Installer string   `json:"alpine_installer,omitempty"`
}

func (s *server) controlView(r *request, c platformsettings.ControlDomain) (any, error) {
	r.w.Header().Set("ETag", revisionTag(c.Revision))
	view := controlView{ControlDomain: c, Endpoints: append([]string{}, s.ControlEndpoints...)}
	if s.Control != nil {
		view.Managed = true
		view.Endpoints = c.Endpoints()
		view.Installer = s.Control.AlpineInstaller(c)
	}
	return view, nil
}

func (s *server) getControl(r *request) (any, error) {
	var current platformsettings.ControlDomain
	if s.Control != nil {
		current = s.Control.Current()
	}
	return s.controlView(r, current)
}

func (s *server) saveControl(r *request) (any, error) {
	if s.Control == nil {
		return nil, problem{409, "static_control", "当前部署使用固定控制地址。"}
	}
	var expected uint64
	if tags := r.Header.Values("If-Match"); len(tags) != 1 || tags[0] != revisionTag(0) {
		revision, err := requiredRevision(r, platformsettings.ErrRevision)
		if err != nil {
			return nil, err
		}
		expected = revision
	}
	var body struct {
		Domain         string `json:"domain"`
		RetirePrevious bool   `json:"retire_previous"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	actor, err := hex.DecodeString(r.principal.ID)
	if err != nil || len(actor) != 16 {
		return nil, invalid
	}
	updated, err := s.Control.Save(r.Context(), actor, expected, body.Domain, body.RetirePrevious)
	if errors.Is(err, platformsettings.ErrInvalid) {
		return nil, problem{400, "invalid_control_domain", "请填写有效的控制域名，不带协议、端口、路径或通配符。"}
	}
	if err != nil {
		return nil, err
	}
	return s.controlView(r, updated)
}
