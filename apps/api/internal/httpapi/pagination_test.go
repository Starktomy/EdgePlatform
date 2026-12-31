package httpapi

import (
	"net/http/httptest"
	"testing"
)

func TestCursorBindsSearchAndActiveButNotLimit(t *testing.T) {
	s := &server{Config: Config{Key: make([]byte, 32), Audience: Customer}}
	makeRequest := func(query string) *request {
		r := &request{Request: httptest.NewRequest("GET", "/api/v1/catalog?"+query, nil)}
		r.principal.ID = "actor"
		return r
	}
	pos := "0123456789abcdef0123456789abcdef"
	cursor := s.signCursor(makeRequest("search=Plan+One&active=true&limit=5"), pos)
	if got, limit, err := s.pagination(makeRequest("active=true&search=Plan%20One&limit=12&cursor=" + cursor)); err != nil || limit != 12 || got != pos {
		t.Fatalf("resume %q %d %v", got, limit, err)
	}
	for _, query := range []string{"", "search=Plan+One&", "search=Plan+One&active=false&", "search=Plan+Other&active=true&", "search=Plan+One&search=Plan+Two&active=true&", "active=true&active=false&search=Plan+One&"} {
		if _, _, err := s.pagination(makeRequest(query + "cursor=" + cursor)); err == nil {
			t.Fatalf("accepted different filter %q", query)
		}
	}
	machineCursor := s.signCursor(makeRequest("machine=node-1&limit=10"), pos)
	if got, _, err := s.pagination(makeRequest("machine=node-1&cursor=" + machineCursor)); err != nil || got != pos {
		t.Fatalf("machine cursor resume %q %v", got, err)
	}
	if _, _, err := s.pagination(makeRequest("machine=node-2&cursor=" + machineCursor)); err == nil {
		t.Fatal("accepted mismatched machine filter")
	}
}
