package httpapi

import (
	"slices"

	"edge.local/platform/apps/api/internal/support"
)

func supportStaff(fn operation) operation {
	return func(r *request) (any, error) {
		if !slices.Contains(r.principal.Roles, "support") && !slices.Contains(r.principal.Roles, "ops") {
			return nil, forbidden
		}
		return fn(r)
	}
}

func (s *server) tickets(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]support.Ticket, error) {
		return s.Support.TicketsPage(r.Context(), r.principal.ID, r.PathValue("project"), after, limit)
	}, func(ticket support.Ticket) string { return ticket.ID })
}

func (s *server) createTicket(r *request) (any, error) {
	var body struct {
		Subject  string `json:"subject"`
		Priority uint32 `json:"priority"`
		Message  string `json:"message"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Support.Create(r.Context(), r.principal.ID, r.PathValue("project"),
		r.Header.Get("Idempotency-Key"), body.Subject, body.Priority, body.Message)
}

func (s *server) ticket(r *request) (any, error) {
	return s.Support.Detail(r.Context(), r.principal.ID, r.PathValue("project"), r.PathValue("id"))
}

func (s *server) ticketMessage(r *request) (any, error) {
	var body struct {
		Message string `json:"message"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Support.AddCustomerMessage(r.Context(), r.principal.ID, r.PathValue("project"), r.PathValue("id"), r.Header.Get("Idempotency-Key"), body.Message)
}

func (s *server) closeTicket(r *request) (any, error) {
	var body struct{}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Support.Close(r.Context(), r.principal.ID, r.PathValue("project"), r.PathValue("id"))
}

func (s *server) adminTickets(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]support.Ticket, error) {
		return s.Support.AdminTicketsPage(r.Context(), r.principal.ID, after, limit)
	}, func(ticket support.Ticket) string { return ticket.ID })
}

func (s *server) adminTicket(r *request) (any, error) {
	return s.Support.AdminDetail(r.Context(), r.principal.ID, r.PathValue("id"))
}

func (s *server) adminTicketMessage(r *request) (any, error) {
	var body struct {
		Message string `json:"message"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Support.AddStaffMessage(r.Context(), r.principal.ID, r.PathValue("id"), r.Header.Get("Idempotency-Key"), body.Message)
}

func (s *server) adminCloseTicket(r *request) (any, error) {
	var body struct{}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Support.AdminClose(r.Context(), r.principal.ID, r.PathValue("id"))
}
