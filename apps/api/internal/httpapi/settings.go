package httpapi

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"edge.local/platform/apps/api/internal/platformsettings"
	"edge.local/platform/contracts/release"
)

func settingsStaff(fn operation) operation {
	return func(r *request) (any, error) {
		if !slices.Contains(r.principal.Roles, "superadmin") {
			return nil, forbidden
		}
		return fn(r)
	}
}

func settingsRevision(r *request) (uint64, error) {
	if tags := r.Header.Values("If-Match"); len(tags) == 1 && tags[0] == revisionTag(0) {
		return 0, nil
	}
	return requiredRevision(r, platformsettings.ErrRevision)
}

func (s *server) smtpSettings(r *request) (any, error) {
	view, err := s.Settings.SMTP(r.Context())
	if errors.Is(err, platformsettings.ErrNotConfigured) {
		r.w.Header().Set("ETag", revisionTag(0))
		return map[string]any{"configured": false, "revision": 0}, nil
	}
	if err == nil {
		r.w.Header().Set("ETag", revisionTag(view.Revision))
	}
	return view, err
}

func (s *server) updateSMTPSettings(r *request) (any, error) {
	expected, err := settingsRevision(r)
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
	recipient := r.principal.Email
	// Generated account names cannot receive mail. Keep the test bounded to
	// the proposed sender until the operator verifies their own mailbox.
	if strings.HasSuffix(recipient, "@edge.invalid") {
		recipient = strings.TrimSpace(input.From)
	}
	view, err := s.Settings.SetSMTP(r.Context(), actor, recipient, expected, input)
	if err == nil {
		r.w.Header().Set("ETag", revisionTag(view.Revision))
	}
	return view, err
}

// ControlSettings is implemented by each replica's live certificate manager.
// Explicitly configured HA deployments expose their endpoints read-only.
type ControlSettings interface {
	Current() platformsettings.ControlDomain
	Save(context.Context, []byte, uint64, string, bool) (platformsettings.ControlDomain, error)
	NodeInstaller(platformsettings.ControlDomain) string
	AlpineInstaller(platformsettings.ControlDomain) string
}

type controlView struct {
	platformsettings.ControlDomain
	Managed         bool     `json:"managed"`
	Endpoints       []string `json:"endpoints"`
	Version         string   `json:"control_version,omitempty"`
	NodeInstaller   string   `json:"node_installer,omitempty"`
	AlpineInstaller string   `json:"alpine_installer,omitempty"`
}

func (s *server) controlView(r *request, c platformsettings.ControlDomain) (any, error) {
	r.w.Header().Set("ETag", revisionTag(c.Revision))
	view := controlView{
		ControlDomain: c,
		Endpoints:     append([]string{}, s.ControlEndpoints...),
		Version:       release.Version,
	}
	if s.Control != nil {
		view.Managed = true
		view.Endpoints = c.Endpoints()
		view.NodeInstaller = s.Control.NodeInstaller(c)
		view.AlpineInstaller = s.Control.AlpineInstaller(c)
	}
	return view, nil
}

func (s *server) publicNodeInstaller(r *request) (any, error) {
	ip, ok := s.source(r.Request)
	if !ok {
		return nil, invalid
	}
	if !s.installerThrottle.allow(ipBucket(ip), time.Now(), 60) {
		return nil, rateLimited
	}
	if s.NodeInstaller == nil {
		return nil, problem{503, "control_not_configured", "请超级管理员先在平台设置中填写节点控制域名。"}
	}
	script := s.NodeInstaller()
	if script == "" {
		return nil, problem{503, "control_not_configured", "请超级管理员先在平台设置中填写节点控制域名。"}
	}
	return textResponse{contentType: "text/x-shellscript; charset=utf-8", body: script}, nil
}

func (s *server) publicMachineCA(r *request) (any, error) {
	ip, ok := s.source(r.Request)
	if !ok {
		return nil, invalid
	}
	if !s.installerThrottle.allow(ipBucket(ip), time.Now(), 60) {
		return nil, rateLimited
	}
	if s.PublicCA == nil {
		return nil, problem{503, "control_not_configured", "设备 CA 尚未就绪。"}
	}
	pem := s.PublicCA()
	if pem == "" {
		return nil, problem{503, "control_not_configured", "设备 CA 尚未就绪。"}
	}
	return textResponse{contentType: "application/x-pem-file", body: pem}, nil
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
	expected, err := settingsRevision(r)
	if err != nil {
		return nil, err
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

func (s *server) subscriptionDeliverySettings(r *request) (any, error) {
	view, err := s.Settings.SubscriptionDelivery(r.Context())
	if err != nil {
		return nil, err
	}
	r.w.Header().Set("ETag", revisionTag(view.Revision))
	return view, nil
}

func (s *server) updateSubscriptionDeliverySettings(r *request) (any, error) {
	expected, err := settingsRevision(r)
	if err != nil {
		return nil, err
	}
	var input platformsettings.SubscriptionDeliveryInput
	if err = decode(r, &input); err != nil {
		return nil, err
	}
	actor, err := hex.DecodeString(r.principal.ID)
	if err != nil || len(actor) != 16 {
		return nil, invalid
	}
	view, err := s.Settings.SetSubscriptionDelivery(r.Context(), actor, expected, input)
	if err == nil {
		s.invalidateSubscriptionDelivery()
		r.w.Header().Set("ETag", revisionTag(view.Revision))
	}
	return view, err
}
