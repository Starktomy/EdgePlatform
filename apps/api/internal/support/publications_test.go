package support

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPublicationVisibilityAndHistory(t *testing.T) {
	db, ctx := testDB(t), t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	want := func(err, expected error) {
		t.Helper()
		if !errors.Is(err, expected) {
			t.Fatalf("got %v, expected %v", err, expected)
		}
	}
	first, second, staff := testID(), testID(), testID()
	for id, role := range map[string]string{first: "customer", second: "customer", staff: "staff"} {
		_, err := db.Exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),?,?,1)", id, role, id+"@example.test")
		check(err)
	}
	_, err := db.Exec(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id) VALUES(UNHEX(?),UNHEX(?),'staff','support',UNHEX(REPEAT('00',16)))`, testID(), staff)
	check(err)
	a, b := New(db), New(db)
	p := Publication{Title: "维护", Text: "<script>title</script>", Locale: "zh-CN"}
	_, err = a.Publish(ctx, first, Notice, "anon", p)
	want(err, ErrDenied)
	_, err = a.Publish(ctx, staff, Notification, "missing", p)
	want(err, ErrInvalid)
	type result struct {
		id  string
		err error
	}
	res := make(chan result, 2)
	for _, service := range []*Service{a, b} {
		go func() { id, err := service.Publish(ctx, staff, Notice, "publish", p); res <- result{id, err} }()
	}
	n1, n2 := <-res, <-res
	check(n1.err)
	check(n2.err)
	if n1.id != n2.id || !validID(n1.id) {
		t.Fatal("concurrent retry created different notices")
	}
	p.CustomerID = first
	_, err = b.Publish(ctx, staff, Notification, "publish", p)
	want(err, ErrConflict)
	private, err := b.Publish(ctx, staff, Notification, "private", p)
	check(err)
	entries, err := a.Inbox(ctx, first, "", 1)
	check(err)
	if len(entries) != 2 || entries[0].ID != private || entries[0].CustomerID != "" || entries[0].AuthorID != "" {
		t.Fatal("incorrect first page or leaked identity")
	}
	next, err := b.Inbox(ctx, first, entries[0].Sequence, 1)
	check(err)
	if len(next) != 1 || next[0].ID != n1.id {
		t.Fatal("bad inbox cursor")
	}
	check(a.ReadNotice(ctx, first, n1.id))
	check(b.ReadNotice(ctx, first, n1.id))
	check(b.ReadNotice(ctx, first, private))
	want(a.ReadNotice(ctx, second, private), ErrNotFound)
	other, err := b.Inbox(ctx, second, "", 10)
	check(err)
	if len(other) != 1 || other[0].ReadAt != nil || other[0].Kind != Notice {
		t.Fatal("leaked private content or another reader's receipt")
	}
	p.CustomerID = staff
	_, err = a.Publish(ctx, staff, Notification, "wrong", p)
	want(err, ErrNotFound)
	p.CustomerID = ""
	p.Category = "新手指南"
	p.Text = strings.Repeat("文", 8192)
	article, err := a.Publish(ctx, staff, Knowledge, "guide", p)
	check(err)
	want(a.ReadNotice(ctx, first, article), ErrNotFound)
	articles, err := b.KnowledgePage(ctx, "指南", "", 5)
	check(err)
	if len(articles) != 1 || articles[0].Text != p.Text || articles[0].AuthorID != "" {
		t.Fatal("knowledge search or public fields")
	}
	p.Replaces = article
	p.Title = "修订"
	newID, err := a.Publish(ctx, staff, Knowledge, "guide-2", p)
	check(err)
	_, err = b.Publish(ctx, staff, Knowledge, "stale", p)
	want(err, ErrConflict)
	articles, err = b.KnowledgePage(ctx, "", "", 10)
	check(err)
	if len(articles) != 1 || articles[0].ID != newID || articles[0].Revision != 2 {
		t.Fatal("old revision visible")
	}
	want(b.Withdraw(ctx, staff, Notice, newID), ErrNotFound)
	check(b.Withdraw(ctx, staff, Knowledge, newID))
	check(a.Withdraw(ctx, staff, Knowledge, newID))
	history, err := b.PublicationPage(ctx, staff, Knowledge, "", 10)
	check(err)
	if len(history) != 2 || history[0].WithdrawnAt == nil || history[1].WithdrawnAt == nil {
		t.Fatal("withdrawal lost history")
	}
	now := time.Now().UTC()
	future, past := now.Add(time.Hour), now.Add(-time.Hour)
	p.Replaces, p.Category = "", ""
	p.PublishAt, p.ExpiresAt = &future, &past
	_, err = b.Publish(ctx, staff, Notice, "dates", p)
	want(err, ErrInvalid)
	p.ExpiresAt = nil
	scheduled, err := b.Publish(ctx, staff, Notice, "scheduled", p)
	check(err)
	want(a.ReadNotice(ctx, first, scheduled), ErrNotFound)
	_, err = db.Exec("UPDATE content_entries SET expires_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?)", private)
	check(err)
	want(b.ReadNotice(ctx, first, private), ErrNotFound)
	check(a.Withdraw(ctx, staff, Notice, n1.id))
	entries, err = b.Inbox(ctx, first, "", 10)
	check(err)
	if len(entries) != 0 {
		t.Fatal("expired, withdrawn or scheduled publication visible")
	}
	_, err = db.Exec("UPDATE staff_roles SET valid_until=UTC_TIMESTAMP(6)")
	check(err)
	_, err = b.Publish(ctx, staff, Notice, "scheduled", p)
	want(err, ErrDenied)
	want(a.Withdraw(ctx, staff, Notice, scheduled), ErrDenied)
}
