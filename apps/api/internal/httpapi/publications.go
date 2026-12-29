package httpapi

import (
	"time"

	"edge.local/platform/apps/api/internal/support"
)

func articleSequence(a support.Article) string { return a.Sequence }

func (s *server) knowledge(r *request) (any, error) {
	ip, ok := s.source(r.Request)
	if !ok || len(r.URL.Query()["search"]) > 1 {
		return nil, invalid
	}
	if !s.throttle.allow("knowledge:"+ip.String(), time.Now()) {
		return nil, rateLimited
	}
	return rowPage(s, r, func(after string, limit int) ([]support.Article, error) {
		return s.Support.KnowledgePage(r.Context(), r.URL.Query().Get("search"), after, limit)
	}, articleSequence)
}

func (s *server) inbox(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]support.Article, error) {
		return s.Support.Inbox(r.Context(), r.principal.ID, after, limit)
	}, articleSequence)
}

func (s *server) markRead(r *request) (any, error) {
	var body struct{}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id := r.PathValue("id")
	err := s.Support.ReadNotice(r.Context(), r.principal.ID, id)
	return receipt(r, id, "read"), err
}

func (s *server) notificationPreferences(r *request) (any, error) {
	enabled, err := s.Support.TicketNotifications(r.Context(), r.principal.ID)
	return map[string]bool{"ticket_reply": enabled}, err
}

func (s *server) setNotificationPreferences(r *request) (any, error) {
	var body struct {
		TicketReply *bool `json:"ticket_reply"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.TicketReply == nil {
		return nil, invalid
	}
	err := s.Support.SetTicketNotifications(r.Context(), r.principal.ID, *body.TicketReply)
	return receipt(r, r.principal.ID, "updated"), err
}

func (s *server) adminPublications(kind string) operation {
	return supportStaff(func(r *request) (any, error) {
		return rowPage(s, r, func(after string, limit int) ([]support.Article, error) {
			return s.Support.PublicationPage(r.Context(), r.principal.ID, kind, after, limit)
		}, articleSequence)
	})
}

func (s *server) publishArticle(kind string) operation {
	return supportStaff(func(r *request) (any, error) {
		var body support.Publication
		if err := decode(r, &body); err != nil {
			return nil, err
		}
		id, err := s.Support.Publish(r.Context(), r.principal.ID, kind, r.Header.Get("Idempotency-Key"), body)
		return receipt(r, id, "created"), err
	})
}

func (s *server) withdrawArticle(kind string) operation {
	return supportStaff(func(r *request) (any, error) {
		if r.Header.Get("If-Match") == "" {
			return nil, problem{428, "precondition_required", "缺少内容版本条件"}
		}
		if len(r.Header.Values("If-Match")) != 1 || r.Header.Get("If-Match") != "*" {
			return nil, problem{412, "precondition_failed", "内容版本不匹配"}
		}
		id := r.PathValue("id")
		err := s.Support.Withdraw(r.Context(), r.principal.ID, kind, id)
		return receipt(r, id, "withdrawn"), err
	})
}
