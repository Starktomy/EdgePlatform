package support

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"
)

const (
	Knowledge    = "knowledge"
	Notice       = "notice"
	Notification = "notification"
	ticketReply  = "ticket_reply"
)

type Publication struct {
	Title      string     `json:"title"`
	Text       string     `json:"text"`
	Category   string     `json:"category,omitempty"`
	Locale     string     `json:"locale"`
	CustomerID string     `json:"customer_id,omitempty"`
	Replaces   string     `json:"replaces,omitempty"`
	PublishAt  *time.Time `json:"publish_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

type Article struct {
	Sequence    string     `json:"-"`
	ID          string     `json:"id"`
	Kind        string     `json:"kind"`
	Title       string     `json:"title"`
	Text        string     `json:"text"`
	Category    string     `json:"category,omitempty"`
	Locale      string     `json:"locale"`
	Revision    uint64     `json:"revision,string"`
	PublishedAt time.Time  `json:"published_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	WithdrawnAt *time.Time `json:"withdrawn_at,omitempty"`
	ReadAt      *time.Time `json:"read_at,omitempty"`
	CustomerID  string     `json:"customer_id,omitempty"`
	AuthorID    string     `json:"author_id,omitempty"`
}

func validContent(text string, limit int, multiline bool) bool {
	return utf8.RuneCountInString(text) <= limit && validText(text, 4*limit, multiline)
}

func (p Publication) valid(kind string) bool {
	if !validContent(p.Title, 256, false) || !validContent(p.Text, 8192, true) ||
		(p.Locale != "zh-CN" && p.Locale != "en") || (p.Replaces != "" && !validID(p.Replaces)) {
		return false
	}
	for _, date := range []*time.Time{p.PublishAt, p.ExpiresAt} {
		if date != nil && (date.UTC().Year() < 1000 || date.UTC().Year() > 9999) {
			return false
		}
	}
	switch kind {
	case Knowledge:
		return validContent(p.Category, 96, false) && p.CustomerID == ""
	case Notice:
		return p.Category == "" && p.CustomerID == ""
	case Notification:
		return p.Category == "" && validID(p.CustomerID) && p.Replaces == ""
	}
	return false
}

// Published bodies are immutable. A replacement withdraws its predecessor in
// the same transaction and receives a fresh ID and its own read receipts.
func (s *Service) Publish(ctx context.Context, actor, kind, key string, p Publication) (string, error) {
	if !p.valid(kind) || len(key) == 0 || len(key) > 96 {
		return "", ErrInvalid
	}
	body, err := json.Marshal(p)
	if err != nil {
		return "", ErrInvalid
	}
	digest := sha256.Sum256(append([]byte(kind), body...))
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = checkStaff(ctx, tx, actor, true); err != nil {
		return "", err
	}
	var prior, entry []byte
	err = tx.QueryRowContext(ctx, `SELECT entry_id,request_digest FROM content_publications
 WHERE author_id=UNHEX(?) AND client_key=?`, actor, key).Scan(&entry, &prior)
	if err == nil {
		if !bytes.Equal(prior, digest[:]) {
			return "", ErrConflict
		}
		return hex.EncodeToString(entry), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}

	var now time.Time
	if err = tx.QueryRowContext(ctx, "SELECT UTC_TIMESTAMP(6)").Scan(&now); err != nil {
		return "", err
	}
	start := now
	if p.PublishAt != nil {
		start = p.PublishAt.UTC().Truncate(time.Microsecond)
		if start.Before(now) {
			start = now
		}
	}
	if p.ExpiresAt != nil {
		end := p.ExpiresAt.UTC().Truncate(time.Microsecond)
		if !end.After(start) {
			return "", ErrInvalid
		}
		p.ExpiresAt = &end
	}
	if kind == Notification {
		var ok int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM identities WHERE id=UNHEX(?) AND audience='customer'
 AND state='active' LOCK IN SHARE MODE`, p.CustomerID).Scan(&ok)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
	}
	id := newID()
	slug, version := id, uint64(1)
	if p.Replaces != "" {
		// Do not silently create a gap between withdrawal and publication.
		if start.After(now) {
			return "", ErrInvalid
		}
		var withdrawn sql.NullTime
		err = tx.QueryRowContext(ctx, `SELECT e.slug,e.revision,d.withdrawn_at FROM content_entries e
 JOIN content_publications d ON d.entry_id=e.id WHERE e.id=UNHEX(?) AND e.kind=? FOR UPDATE`, p.Replaces, kind).Scan(&slug, &version, &withdrawn)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
		if withdrawn.Valid {
			return "", ErrConflict
		}
		version++
		if err = withdrawTx(ctx, tx, actor, kind, p.Replaces); err != nil {
			return "", err
		}
	}
	err = storePublication(ctx, tx, actor, kind, id, slug, version, p, start, key, digest[:])
	if err != nil {
		return "", err
	}
	return id, tx.Commit()
}

func storePublication(ctx context.Context, tx *sql.Tx, actor, kind, id, slug string, version uint64, p Publication, start time.Time, key string, digest []byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO content_entries
 (id,kind,slug,locale,category,revision,content_ref,published_at,expires_at)
 VALUES(UNHEX(?),?,?,?,?,?,?,?,?)`, id, kind, slug, p.Locale, p.Category, version, "db:"+id, start, p.ExpiresAt)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO content_publications
 (entry_id,author_id,recipient_id,client_key,request_digest,title,body,created_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(NULLIF(?,'')),NULLIF(?,''),?,?,?,UTC_TIMESTAMP(6))`, id, actor, p.CustomerID, key, digest, p.Title, p.Text)
	return err
}

func withdrawTx(ctx context.Context, tx *sql.Tx, actor, kind, id string) error {
	result, err := tx.ExecContext(ctx, `UPDATE content_publications d JOIN content_entries e ON e.id=d.entry_id
 SET d.withdrawn_at=UTC_TIMESTAMP(6),d.withdrawn_by=UNHEX(?) WHERE e.id=UNHEX(?) AND e.kind=? AND d.withdrawn_at IS NULL`, actor, id, kind)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil || n != 0 {
		return err
	}
	var ok int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM content_entries e JOIN content_publications d ON d.entry_id=e.id
 WHERE e.id=UNHEX(?) AND e.kind=?`, id, kind).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func (s *Service) Withdraw(ctx context.Context, actor, kind, id string) error {
	if !validID(id) || kind != Notice && kind != Knowledge && kind != Notification {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = checkStaff(ctx, tx, actor, true); err != nil {
		return err
	}
	if err = withdrawTx(ctx, tx, actor, kind, id); err != nil {
		return err
	}
	return tx.Commit()
}

// A ticket reply and its optional inbox notification share the ticket's
// transaction and idempotency key. Do not copy project content to the inbox.
func notifyReply(ctx context.Context, tx *sql.Tx, actor, ticketID string) error {
	var customer, locale string
	var now time.Time
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(i.id)),i.locale,UTC_TIMESTAMP(6)
 FROM tickets t JOIN identities i ON i.id=t.opened_by AND i.audience='customer' AND i.state='active'
 JOIN memberships m ON m.user_id=i.id JOIN projects p ON p.org_id=m.org_id AND p.id=t.project_id
 LEFT JOIN project_roles pr ON pr.project_id=p.id AND pr.org_id=p.org_id AND pr.user_id=i.id
 LEFT JOIN notification_preferences n ON n.identity_id=i.id AND n.channel='inbox' AND n.event_type='ticket_reply'
 WHERE t.id=UNHEX(?) AND (m.role_key IN ('owner','admin') OR pr.user_id IS NOT NULL)
 AND COALESCE(n.enabled,1)=1`, ticketID).Scan(&customer, &locale, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	p := Publication{CustomerID: customer, Locale: locale, Title: "工单有新回复", Text: "客服已回复你的工单，请前往对应项目的工单列表查看。"}
	if locale == "en" {
		p.Title = "New ticket reply"
		p.Text = "Support replied to your ticket. Open the ticket list in your project to read the reply."
	}
	id := newID()
	return storePublication(ctx, tx, actor, ticketReply, id, id, 1, p, now, "", nil)
}
