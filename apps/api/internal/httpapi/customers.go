package httpapi

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"edge.local/platform/apps/api/internal/identity"
)

func customerStaff(op operation) operation {
	return func(r *request) (any, error) {
		if !slices.Contains(r.principal.Roles, "customers") {
			return nil, forbidden
		}
		return op(r)
	}
}

func (s *server) adminCustomers(r *request) (any, error) {
	if len(r.URL.Query()["search"]) > 1 {
		return nil, invalid
	}
	return rowPage(s, r, func(cursor string, limit int) ([]identity.CustomerAccount, error) {
		return s.Identity.Customers(r.Context(), r.principal.ID, r.URL.Query().Get("search"), cursor, limit)
	}, func(row identity.CustomerAccount) string { return row.ID })
}

func (s *server) adminCustomer(r *request) (any, error) {
	item, err := s.Identity.CustomerDetail(r.Context(), r.principal.ID, r.PathValue("id"))
	if err == nil {
		r.w.Header().Set("ETag", profileTag(item.Revision))
	}
	return item, err
}

func profileTag(version uint64) string {
	return strconv.Quote(strconv.FormatUint(version, 10))
}

func (s *server) customerChange(action string) operation {
	return func(r *request) (any, error) {
		target := r.PathValue("id")
		if s.Audience == Customer {
			target = r.principal.ID
		}
		tag := r.Header.Get("If-Match")
		if tag == "" {
			return nil, problem{428, "precondition_required", "缺少账户版本条件"}
		}
		version, err := strconv.ParseUint(strings.Trim(tag, "\""), 10, 64)
		if len(r.Header.Values("If-Match")) != 1 || err != nil || version == 0 || profileTag(version) != tag {
			return nil, identity.ErrStaleProfile
		}
		change := identity.AccountChange{Action: action, Revision: version}
		if action == "profile" {
			if err := decode(r, &change.Profile); err != nil {
				return nil, err
			}
		} else {
			var body struct {
				Reason string     `json:"reason"`
				Until  *time.Time `json:"until"`
			}
			if err := decode(r, &body); err != nil {
				return nil, err
			}
			change.Reason = body.Reason
			if body.Until != nil {
				until := body.Until.UTC()
				change.Until = &until
			}
		}
		if err := s.Identity.UpdateCustomer(r.Context(), r.principal.ID, target, r.Header.Get("Idempotency-Key"), change); err != nil {
			return nil, err
		}
		return receipt(r, target, "updated"), nil
	}
}
