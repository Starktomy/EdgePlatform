package support

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
)

const visibleArticle = ` d.withdrawn_at IS NULL AND e.published_at<=UTC_TIMESTAMP(6)
 AND (e.expires_at IS NULL OR e.expires_at>UTC_TIMESTAMP(6))`

const inboxArticle = ` ((e.kind='notice' AND d.recipient_id IS NULL)
 OR (e.kind IN ('ticket_reply','notification') AND d.recipient_id=UNHEX(?)))`

func (s *Service) KnowledgePage(ctx context.Context, search, after string, limit int) ([]Article, error) {
	if search != "" && !validContent(search, 96, false) {
		return nil, ErrInvalid
	}
	return s.articlePage(ctx, "", Knowledge, search, after, limit, false)
}

func (s *Service) Inbox(ctx context.Context, customer, after string, limit int) ([]Article, error) {
	if !validID(customer) {
		return nil, ErrDenied
	}
	return s.articlePage(ctx, customer, "", "", after, limit, false)
}

func (s *Service) PublicationPage(ctx context.Context, actor, kind, after string, limit int) ([]Article, error) {
	if kind != Notice && kind != Knowledge && kind != Notification {
		return nil, ErrInvalid
	}
	return s.articlePage(ctx, actor, kind, "", after, limit, true)
}

func (s *Service) articlePage(ctx context.Context, actor, kind, search, after string, limit int, admin bool) ([]Article, error) {
	if limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	fields := "NULL,'',''"
	from := ` FROM content_publications d JOIN content_entries e ON e.id=d.entry_id `
	var filter string
	var args []any
	switch {
	case admin:
		if err = authorizeStaff(ctx, tx, actor); err != nil {
			return nil, err
		}
		fields = "NULL,LOWER(HEX(d.author_id)),COALESCE(LOWER(HEX(d.recipient_id)),'')"
		filter = "e.kind=?"
		args = []any{kind}
	case kind == Knowledge:
		filter = visibleArticle + " AND e.kind='knowledge' AND d.recipient_id IS NULL"
		if search != "" {
			filter += ` AND (LOCATE(LOWER(?),LOWER(d.title))>0 OR LOCATE(LOWER(?),LOWER(d.body))>0
 OR LOCATE(LOWER(?),LOWER(e.category))>0)`
			args = []any{search, search, search}
		}
	default:
		fields = "r.read_at,'',''"
		from += " LEFT JOIN content_reads r ON r.entry_id=e.id AND r.customer_id=UNHEX(?) "
		filter = visibleArticle + " AND " + inboxArticle
		args = []any{actor, actor}
	}
	if after != "" {
		cursor, err := strconv.ParseUint(after, 10, 64)
		if err != nil || cursor == 0 {
			return nil, ErrInvalid
		}
		filter += " AND d.sequence_id<?"
		args = append(args, cursor)
	}
	rows, err := tx.QueryContext(ctx, `SELECT d.sequence_id,LOWER(HEX(e.id)),e.kind,d.title,d.body,e.category,
 e.locale,e.revision,e.published_at,e.expires_at,d.withdrawn_at,`+fields+from+" WHERE "+filter+
		" ORDER BY d.sequence_id DESC LIMIT ?", append(args, limit+1)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Article, 0, limit+1)
	for rows.Next() {
		var a Article
		if err = rows.Scan(&a.Sequence, &a.ID, &a.Kind, &a.Title, &a.Text, &a.Category, &a.Locale, &a.Revision, &a.PublishedAt,
			&a.ExpiresAt, &a.WithdrawnAt, &a.ReadAt, &a.AuthorID, &a.CustomerID); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Service) ReadNotice(ctx context.Context, customer, id string) error {
	if !validID(customer) || !validID(id) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var ok int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM content_publications d JOIN content_entries e ON e.id=d.entry_id
 WHERE e.id=UNHEX(?) AND `+visibleArticle+" AND "+inboxArticle+" LOCK IN SHARE MODE", id, customer).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO content_reads(entry_id,customer_id,read_at)
 VALUES(UNHEX(?),UNHEX(?),UTC_TIMESTAMP(6)) ON DUPLICATE KEY UPDATE read_at=read_at`, id, customer)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) TicketNotifications(ctx context.Context, customer string) (bool, error) {
	if !validID(customer) {
		return false, ErrInvalid
	}
	var enabled bool
	err := s.db.QueryRowContext(ctx, `SELECT enabled FROM notification_preferences WHERE identity_id=UNHEX(?)
 AND channel='inbox' AND event_type='ticket_reply'`, customer).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return enabled, err
}

func (s *Service) SetTicketNotifications(ctx context.Context, customer string, enabled bool) error {
	if !validID(customer) {
		return ErrInvalid
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO notification_preferences(id,identity_id,event_type,channel,enabled)
 VALUES(UNHEX(?),UNHEX(?),'ticket_reply','inbox',?) ON DUPLICATE KEY UPDATE enabled=VALUES(enabled)`, newID(), customer, enabled)
	return err
}
