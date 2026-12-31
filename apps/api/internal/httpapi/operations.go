package httpapi

import (
	"net/http"
	"strconv"
	"time"

	"edge.local/platform/apps/api/internal/authorization"
	"edge.local/platform/apps/api/internal/commerce"
	"edge.local/platform/apps/api/internal/identity"
)

func receipt(r *request, id, status string) map[string]string {
	data := map[string]string{"request_id": r.requestID, "status": status}
	if id != "" {
		data["resource_id"] = id
	}
	return data
}

func (s *server) challenge(r *request) (any, error) {
	var body struct {
		Email   string `json:"email"`
		Purpose string `json:"purpose"`
	}
	if e := decode(r, &body); e != nil {
		return nil, e
	}
	if body.Purpose == "recover" {
		id, e := s.Identity.RecoveryChallenge(r.Context(), body.Email)
		return receipt(r, id, "challenge_requested"), e
	}
	if body.Purpose != "register" {
		return nil, invalid
	}
	id, e := s.Identity.Challenge(r.Context(), body.Email)
	return receipt(r, id, "challenge_sent"), e
}

func (s *server) register(r *request) (any, error) {
	var body struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		ChallengeID string `json:"challenge_id"`
		Code        string `json:"code"`
	}
	if e := decode(r, &body); e != nil {
		return nil, e
	}
	id, e := s.Identity.Register(r.Context(), body.Email, body.Password, body.ChallengeID, body.Code)
	return receipt(r, id, "registered"), e
}

func (s *server) login(r *request) (any, error) {
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if e := decode(r, &body); e != nil {
		return nil, e
	}
	res, e := s.Identity.Login(r.Context(), s.Audience, body.Email, body.Password)
	if e != nil {
		return nil, e
	}
	if res.ChallengeID != "" {
		if res.Token != "" {
			return nil, forbidden
		}
		return map[string]any{"challenge_id": res.ChallengeID, "status": "mfa_required", "expires_at": res.ExpiresAt}, nil
	}
	return s.issue(r, res)
}

func (s *server) verifyLogin(r *request) (any, error) {
	var body struct {
		ChallengeID string `json:"challenge_id"`
		Code        string `json:"code"`
	}
	if e := decode(r, &body); e != nil {
		return nil, e
	}
	verify := s.Identity.VerifyCustomer
	if s.Audience == Staff {
		verify = s.Identity.VerifyStaff
	}
	res, e := verify(r.Context(), body.ChallengeID, body.Code)
	if e != nil {
		return nil, e
	}
	return s.issue(r, res)
}

func (s *server) cookieFor(value string, expiry time.Time) *http.Cookie {
	return &http.Cookie{Name: s.cookie, Value: value, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, Path: "/", Expires: expiry}
}

func (s *server) issue(r *request, res identity.LoginResult) (any, error) {
	if res.Token == "" || res.CSRFToken == "" {
		return nil, forbidden
	}
	http.SetCookie(r.w, s.cookieFor(res.Token, res.ExpiresAt))
	return map[string]any{"status": "authenticated", "expires_at": res.ExpiresAt, "csrf_token": res.CSRFToken}, nil
}

func (s *server) profile(r *request) (any, error) {
	p := r.principal
	if p.Roles == nil {
		p.Roles = []string{}
	}
	r.w.Header().Set("ETag", revisionTag(p.ProfileVersion))
	return map[string]any{"id": p.ID, "email_mfa": p.EmailMFA, "name": p.Name, "locale": p.Locale, "revision": strconv.FormatUint(p.ProfileVersion, 10), "email": p.Email, "roles": p.Roles, "session_id": p.SessionID, "csrf_token": p.CSRFToken}, nil
}

func (s *server) customerSessions(r *request) (any, error) {
	return rowPage(s, r, func(cursor string, limit int) ([]identity.SessionInfo, error) {
		return s.Identity.CustomerSessions(r.Context(), r.principal.ID, cursor, limit)
	}, func(row identity.SessionInfo) string { return row.ID })
}

func (s *server) recoverPassword(r *request) (any, error) {
	var body struct {
		ChallengeID string `json:"challenge_id"`
		Code        string `json:"code"`
		Password    string `json:"new_password"`
	}
	if e := decode(r, &body); e != nil {
		return nil, e
	}
	if e := s.Identity.RecoverPassword(r.Context(), body.ChallengeID, body.Code, body.Password); e != nil {
		return nil, e
	}
	return receipt(r, "", "password_reset"), nil
}

func (s *server) beginMFA(r *request) (any, error) {
	var body struct {
		Email    string `json:"email"`
		Action   string `json:"action"`
		Password string `json:"password"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if !s.accountThrottle.allow("password:"+r.principal.ID, time.Now(), 24) {
		return nil, rateLimited
	}
	id, err := s.Identity.BeginMFA(r.Context(), s.Audience, r.token, body.Password, body.Action, body.Email)
	return receipt(r, id, "challenge_sent"), err
}

func (s *server) changeMFA(r *request) (any, error) {
	var body struct {
		Email       string `json:"email"`
		Action      string `json:"action"`
		ChallengeID string `json:"challenge_id"`
		Code        string `json:"code"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if err := s.Identity.SetMFA(r.Context(), s.Audience, r.token, r.principal.SessionID, body.Action, body.ChallengeID, body.Code, body.Email); err != nil {
		return nil, err
	}
	s.clearSessionCookie(r)
	return receipt(r, r.principal.ID, "mfa_changed"), nil
}

func (s *server) changePassword(r *request) (any, error) {
	var body struct {
		Old string `json:"old_password"`
		New string `json:"new_password"`
	}
	if e := decode(r, &body); e != nil {
		return nil, e
	}
	if !s.accountThrottle.allow("password:"+r.principal.ID, time.Now(), 24) {
		return nil, rateLimited
	}
	if e := s.Identity.ChangeAccountPassword(r.Context(), s.Audience, r.token, body.Old, body.New); e != nil {
		return nil, e
	}
	s.clearSessionCookie(r)
	return receipt(r, "", "password_changed"), nil
}

func (s *server) clearSessionCookie(r *request) {
	c := s.cookieFor("", time.Unix(1, 0))
	c.MaxAge = -1
	http.SetCookie(r.w, c)
}

func (s *server) logout(r *request) (any, error) {
	if s.Audience != Customer && r.PathValue("id") != r.principal.SessionID {
		return nil, forbidden
	}
	switch r.Header.Get("If-Match") {
	case "":
		return nil, problem{428, "precondition_required", "缺少会话条件"}
	case "*":
	default:
		return nil, problem{412, "precondition_failed", "会话条件不匹配"}
	}
	if r.PathValue("id") != r.principal.SessionID {
		if e := s.Identity.RevokeCustomerSession(r.Context(), r.principal.ID, r.PathValue("id")); e != nil {
			return nil, e
		}
		return receipt(r, r.PathValue("id"), "revoked"), nil
	}
	if e := s.Identity.Logout(r.Context(), s.Audience, r.token); e != nil {
		return nil, e
	}
	s.clearSessionCookie(r)
	return receipt(r, r.principal.SessionID, "revoked"), nil
}

func (s *server) catalog(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]commerce.Plan, error) {
		return s.Commerce.CatalogPage(r.Context(), r.URL.Query().Get("search"), after, limit)
	}, func(v commerce.Plan) string { return v.ID })
}

func (s *server) organizations(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]commerce.Organization, error) {
		return s.Commerce.OrganizationsPage(r.Context(), r.principal.ID, r.URL.Query().Get("search"), after, limit)
	}, func(v commerce.Organization) string { return v.ID })
}

func (s *server) projects(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]commerce.Project, error) {
		return s.Commerce.ProjectsPage(r.Context(), r.principal.ID, r.PathValue("org"), r.URL.Query().Get("search"), after, limit)
	}, func(v commerce.Project) string { return v.ID })
}

func (s *server) quote(r *request) (any, error) {
	var body struct {
		ProjectID  string               `json:"project_id"`
		Items      []commerce.QuoteItem `json:"items"`
		Currency   string               `json:"currency"`
		Coupon     string               `json:"coupon"`
		UseBalance *bool                `json:"use_balance"`
	}
	if e := decode(r, &body); e != nil {
		return nil, e
	}
	if body.UseBalance == nil {
		return nil, invalid
	}
	in := commerce.QuoteInput{ProjectID: body.ProjectID, Items: body.Items, Currency: body.Currency, Coupon: body.Coupon, UseBalance: *body.UseBalance}
	return s.Commerce.Quote(r.Context(), r.principal.ID, r.PathValue("org"), r.Header.Get("Idempotency-Key"), in)
}

func (s *server) place(r *request) (any, error) {
	var body struct {
		QuoteID string `json:"quote_id"`
	}
	if e := decode(r, &body); e != nil {
		return nil, e
	}
	id, e := s.Commerce.Place(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.PathValue("org"), r.Header.Get("Idempotency-Key"), body.QuoteID)
	return receipt(r, id, "pending"), e
}

func (s *server) orders(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]commerce.Order, error) {
		return s.Commerce.OrdersPage(r.Context(), r.principal.ID, r.PathValue("org"), after, limit)
	}, func(o commerce.Order) string { return o.ID })
}

func (s *server) detail(r *request) (any, error) {
	return s.Commerce.Detail(r.Context(), r.principal.ID, r.PathValue("org"), r.PathValue("id"))
}

func (s *server) adminOrders(r *request) (any, error) {
	if !authorization.Finance.Allows(r.principal.Roles) {
		return nil, forbidden
	}
	return rowPage(s, r, func(after string, limit int) ([]commerce.Order, error) {
		return s.Commerce.AdminOrdersPage(r.Context(), after, limit)
	}, func(o commerce.Order) string { return o.ID })
}
