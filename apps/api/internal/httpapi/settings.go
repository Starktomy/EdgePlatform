package httpapi

import (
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
