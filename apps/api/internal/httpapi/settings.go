package httpapi

import (
	"encoding/hex"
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
	view, err := s.Settings.SetSMTP(r.Context(), actor, expected, input)
	if err == nil {
		r.w.Header().Set("ETag", revisionTag(view.Revision))
	}
	return view, err
}
