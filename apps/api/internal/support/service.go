// Package support manages project tickets, publications and customer inboxes.
package support

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"edge.local/platform/apps/api/internal/lifecycle"
)

var (
	ErrInvalid  = errors.New("invalid support request")
	ErrDenied   = errors.New("support action denied")
	ErrConflict = errors.New("support request conflicts with current state")
	ErrNotFound = errors.New("support resource not found")
)

type Ticket struct {
	ID         string `json:"id"`
	ProjectID  string `json:"project_id"`
	Subject    string `json:"subject"`
	Priority   uint32 `json:"priority"`
	State      string `json:"state"`
	AssignedTo string `json:"assigned_to,omitempty"`
	CreatedAt  string `json:"created_at"`
}

type Message struct {
	ID        string `json:"id"`
	TicketID  string `json:"ticket_id"`
	SenderID  string `json:"sender_id"`
	Audience  string `json:"audience"`
	Content   string `json:"content"`
	CreatedAt string `json:"sent_at"`
}

type TicketDetail struct {
	Ticket
	Messages []Message `json:"messages"`
}

type Service struct{ db *sql.DB }

func New(db *sql.DB) *Service { return &Service{db: db} }

func validID(value string) bool {
	if len(value) != 32 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func rawID(value string) []byte {
	raw, _ := hex.DecodeString(value)
	return raw
}

func validText(value string, max int, multiline bool) bool {
	if value == "" || strings.TrimSpace(value) != value || len(value) > max || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if character == 0 || !multiline && (character == '\n' || character == '\r') {
			return false
		}
	}
	return true
}

func newID() string {
	var id [16]byte
	_, _ = rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func authorizeCustomerProject(ctx context.Context, tx *sql.Tx, userID, projectID string, write bool) error {
	if !validID(userID) || !validID(projectID) {
		return ErrInvalid
	}
	var ok int
	query := `SELECT 1 FROM memberships m
 JOIN projects p ON m.org_id=p.org_id
 JOIN identities i ON i.id=m.user_id AND i.audience=m.audience AND i.state='active'
 LEFT JOIN project_roles pr ON pr.project_id=p.id AND pr.org_id=p.org_id AND pr.user_id=m.user_id
 WHERE p.id=UNHEX(?) AND m.user_id=UNHEX(?) AND m.audience='customer'
 AND (m.role_key IN ('owner','admin') OR (pr.user_id IS NOT NULL AND (? OR pr.role_key IN ('owner','admin','developer'))))`
	if write {
		// Serialize concurrent creates by this member, including the first use
		// of an idempotency key, and keep authorization valid through commit.
		query += " FOR UPDATE"
	}
	err := tx.QueryRowContext(ctx, query, projectID, userID, !write).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	return err
}

func authorizeStaff(ctx context.Context, tx *sql.Tx, actor string) error {
	return checkStaff(ctx, tx, actor, false)
}

func checkStaff(ctx context.Context, tx *sql.Tx, actor string, lock bool) error {
	if !validID(actor) {
		return ErrDenied
	}
	var ok int
	query := `SELECT 1 FROM staff_roles r JOIN identities i ON i.id=r.identity_id AND i.audience=r.audience
 WHERE r.identity_id=UNHEX(?) AND r.audience='staff' AND r.role_key IN ('support','ops') AND r.scope_id=UNHEX(REPEAT('00',16))
 AND i.state='active' AND (r.valid_until IS NULL OR r.valid_until>UTC_TIMESTAMP(6)) LIMIT 1`
	if lock {
		query += " FOR UPDATE"
	}
	err := tx.QueryRowContext(ctx, query, actor).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	return err
}

func (s *Service) Create(ctx context.Context, userID, projectID, key, subject string, priority uint32, content string) (TicketDetail, error) {
	if !validID(projectID) || len(key) < 1 || len(key) > 96 || !validText(subject, 200, false) ||
		priority < 1 || priority > 4 || !validText(content, 400, true) {
		return TicketDetail{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return TicketDetail{}, err
	}
	defer tx.Rollback()
	if err = authorizeCustomerProject(ctx, tx, userID, projectID, true); err != nil {
		return TicketDetail{}, err
	}
	scope := rawID(projectID)
	digest := sha256.Sum256([]byte("support.ticket.create\x00" + subject + "\x00" + content + "\x00" + strconv.FormatUint(uint64(priority), 10)))
	var prior, resultRef []byte
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=? AND action_key='support.ticket.create' AND client_key=? FOR UPDATE`,
		userID, scope, []byte(key)).Scan(&prior, &resultRef)
	if err == nil {
		if !bytes.Equal(prior, digest[:]) || len(resultRef) != 16 {
			return TicketDetail{}, ErrConflict
		}
		return loadDetailTx(ctx, tx, hex.EncodeToString(resultRef))
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return TicketDetail{}, err
	}
	if !lifecycle.Allowed("tickets", "", "open") {
		return TicketDetail{}, ErrConflict
	}
	ticketID, messageID := newID(), newID()
	if _, err = tx.ExecContext(ctx, `INSERT INTO tickets(id,project_id,opened_by,subject,priority,state,created_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,'open',UTC_TIMESTAMP(6))`, ticketID, projectID, userID, subject, priority); err != nil {
		return TicketDetail{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO ticket_messages(id,ticket_id,sender_id,audience,content_ref,sent_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'customer',?,UTC_TIMESTAMP(6))`, messageID, ticketID, userID, []byte(content)); err != nil {
		return TicketDetail{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),?,'support.ticket.create',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 30 DAY)`,
		newID(), userID, scope, []byte(key), digest[:], rawID(ticketID)); err != nil {
		return TicketDetail{}, err
	}
	detail, err := loadDetailTx(ctx, tx, ticketID)
	if err != nil {
		return TicketDetail{}, err
	}
	if err = tx.Commit(); err != nil {
		return TicketDetail{}, err
	}
	return detail, nil
}

func (s *Service) TicketsPage(ctx context.Context, userID, projectID, after string, limit int) ([]Ticket, error) {
	if !validID(projectID) || limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeCustomerProject(ctx, tx, userID, projectID, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(project_id)),subject,priority,state,
 COALESCE(LOWER(HEX(assigned_to)),''),DATE_FORMAT(created_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM tickets WHERE project_id=UNHEX(?) AND (?='' OR id>UNHEX(?)) ORDER BY id LIMIT ?`,
		projectID, after, after, limit+1)
	return collectTickets(rows, err)
}

func (s *Service) Detail(ctx context.Context, userID, projectID, ticketID string) (TicketDetail, error) {
	if !validID(projectID) || !validID(ticketID) {
		return TicketDetail{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return TicketDetail{}, err
	}
	defer tx.Rollback()
	if err = authorizeCustomerProject(ctx, tx, userID, projectID, false); err != nil {
		return TicketDetail{}, err
	}
	detail, err := loadDetailTx(ctx, tx, ticketID)
	if err != nil {
		return TicketDetail{}, err
	}
	if detail.ProjectID != projectID {
		return TicketDetail{}, ErrNotFound
	}
	return detail, nil
}

func (s *Service) AddCustomerMessage(ctx context.Context, userID, projectID, ticketID, key, content string) (TicketDetail, error) {
	return s.addMessage(ctx, userID, projectID, ticketID, "customer", key, content)
}

func (s *Service) AddStaffMessage(ctx context.Context, actor, ticketID, key, content string) (TicketDetail, error) {
	if !validID(ticketID) || !validText(content, 400, true) {
		return TicketDetail{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return TicketDetail{}, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor); err != nil {
		return TicketDetail{}, err
	}
	if err = addMessageTx(ctx, tx, actor, ticketID, "staff", key, content); err != nil {
		return TicketDetail{}, err
	}
	detail, err := loadDetailTx(ctx, tx, ticketID)
	if err != nil {
		return TicketDetail{}, err
	}
	if err = tx.Commit(); err != nil {
		return TicketDetail{}, err
	}
	return detail, nil
}

func (s *Service) addMessage(ctx context.Context, userID, projectID, ticketID, audience, key, content string) (TicketDetail, error) {
	if !validID(projectID) || !validID(ticketID) || !validText(content, 400, true) {
		return TicketDetail{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return TicketDetail{}, err
	}
	defer tx.Rollback()
	if err = authorizeCustomerProject(ctx, tx, userID, projectID, true); err != nil {
		return TicketDetail{}, err
	}
	var project string
	if err = tx.QueryRowContext(ctx, "SELECT LOWER(HEX(project_id)) FROM tickets WHERE id=UNHEX(?) FOR UPDATE", ticketID).Scan(&project); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TicketDetail{}, ErrNotFound
		}
		return TicketDetail{}, err
	}
	if project != projectID {
		return TicketDetail{}, ErrNotFound
	}
	if err = addMessageTx(ctx, tx, userID, ticketID, audience, key, content); err != nil {
		return TicketDetail{}, err
	}
	detail, err := loadDetailTx(ctx, tx, ticketID)
	if err != nil {
		return TicketDetail{}, err
	}
	if err = tx.Commit(); err != nil {
		return TicketDetail{}, err
	}
	return detail, nil
}

func addMessageTx(ctx context.Context, tx *sql.Tx, senderID, ticketID, audience, key, content string) error {
	var state string
	if err := tx.QueryRowContext(ctx, "SELECT state FROM tickets WHERE id=UNHEX(?) FOR UPDATE", ticketID).Scan(&state); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if len(key) == 0 || len(key) > 96 {
		return ErrInvalid
	}
	digest := sha256.Sum256([]byte(audience + "\x00" + content))
	var stored []byte
	err := tx.QueryRowContext(ctx, `SELECT request_digest FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key='support.message' AND client_key=? FOR UPDATE`, senderID, ticketID, key).Scan(&stored)
	if err == nil {
		if !bytes.Equal(stored, digest[:]) {
			return ErrConflict
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if state == "closed" {
		return ErrConflict
	}
	next := "waiting_staff"
	if audience == "staff" {
		next = "waiting_customer"
	}
	if state != next && !lifecycle.Allowed("tickets", state, next) {
		return ErrConflict
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM ticket_messages WHERE ticket_id=UNHEX(?)", ticketID).Scan(&count); err != nil {
		return err
	}
	if count >= 512 {
		return ErrConflict
	}
	messageID := newID()
	if _, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'support.message',?,?,UNHEX(?),UTC_TIMESTAMP(6)+INTERVAL 30 DAY)`,
		newID(), senderID, ticketID, key, digest[:], messageID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ticket_messages(id,ticket_id,sender_id,audience,content_ref,sent_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,UTC_TIMESTAMP(6))`, messageID, ticketID, senderID, audience, []byte(content)); err != nil {
		return err
	}
	if audience == "staff" {
		if err = notifyReply(ctx, tx, senderID, ticketID); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE tickets SET state=?,assigned_to=IF(?='staff',COALESCE(assigned_to,UNHEX(?)),assigned_to)
 WHERE id=UNHEX(?) AND state=?`, next, audience, senderID, ticketID, state)
	return err
}

func (s *Service) Close(ctx context.Context, userID, projectID, ticketID string) (TicketDetail, error) {
	if !validID(projectID) || !validID(ticketID) {
		return TicketDetail{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return TicketDetail{}, err
	}
	defer tx.Rollback()
	if err = authorizeCustomerProject(ctx, tx, userID, projectID, true); err != nil {
		return TicketDetail{}, err
	}
	if err = closeTicketTx(ctx, tx, ticketID, projectID); err != nil {
		return TicketDetail{}, err
	}
	detail, err := loadDetailTx(ctx, tx, ticketID)
	if err != nil {
		return TicketDetail{}, err
	}
	if err = tx.Commit(); err != nil {
		return TicketDetail{}, err
	}
	return detail, nil
}

func (s *Service) AdminClose(ctx context.Context, actor, ticketID string) (TicketDetail, error) {
	if !validID(ticketID) {
		return TicketDetail{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return TicketDetail{}, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor); err != nil {
		return TicketDetail{}, err
	}
	if err = closeTicketTx(ctx, tx, ticketID, ""); err != nil {
		return TicketDetail{}, err
	}
	detail, err := loadDetailTx(ctx, tx, ticketID)
	if err != nil {
		return TicketDetail{}, err
	}
	if err = tx.Commit(); err != nil {
		return TicketDetail{}, err
	}
	return detail, nil
}

func closeTicketTx(ctx context.Context, tx *sql.Tx, ticketID, projectID string) error {
	var state, project string
	if err := tx.QueryRowContext(ctx, `SELECT state,LOWER(HEX(project_id)) FROM tickets WHERE id=UNHEX(?) FOR UPDATE`, ticketID).Scan(&state, &project); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if projectID != "" && project != projectID {
		return ErrNotFound
	}
	if state == "closed" {
		return nil
	}
	if !lifecycle.Allowed("tickets", state, "closed") {
		return ErrConflict
	}
	_, err := tx.ExecContext(ctx, "UPDATE tickets SET state='closed' WHERE id=UNHEX(?) AND state=?", ticketID, state)
	return err
}

func (s *Service) AdminTicketsPage(ctx context.Context, actor, after string, limit int) ([]Ticket, error) {
	if !validID(actor) || limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(project_id)),subject,priority,state,
 COALESCE(LOWER(HEX(assigned_to)),''),DATE_FORMAT(created_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM tickets WHERE ?='' OR id>UNHEX(?) ORDER BY id LIMIT ?`, after, after, limit+1)
	return collectTickets(rows, err)
}

func (s *Service) AdminDetail(ctx context.Context, actor, ticketID string) (TicketDetail, error) {
	if !validID(actor) || !validID(ticketID) {
		return TicketDetail{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return TicketDetail{}, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor); err != nil {
		return TicketDetail{}, err
	}
	return loadDetailTx(ctx, tx, ticketID)
}

func collectTickets(rows *sql.Rows, err error) ([]Ticket, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Ticket, 0)
	for rows.Next() {
		var ticket Ticket
		if err := rows.Scan(&ticket.ID, &ticket.ProjectID, &ticket.Subject, &ticket.Priority, &ticket.State,
			&ticket.AssignedTo, &ticket.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ticket)
	}
	return out, rows.Err()
}

func loadDetailTx(ctx context.Context, tx *sql.Tx, ticketID string) (TicketDetail, error) {
	var detail TicketDetail
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(project_id)),subject,priority,state,
 COALESCE(LOWER(HEX(assigned_to)),''),DATE_FORMAT(created_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM tickets WHERE id=UNHEX(?)`, ticketID).Scan(&detail.ID, &detail.ProjectID, &detail.Subject,
		&detail.Priority, &detail.State, &detail.AssignedTo, &detail.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return TicketDetail{}, ErrNotFound
	}
	if err != nil {
		return TicketDetail{}, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(ticket_id)),LOWER(HEX(sender_id)),audience,
 CAST(content_ref AS CHAR),DATE_FORMAT(sent_at,'%Y-%m-%dT%H:%i:%s.%fZ') FROM ticket_messages
 WHERE ticket_id=UNHEX(?) ORDER BY sent_at,id`, ticketID)
	if err != nil {
		return TicketDetail{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var message Message
		if err := rows.Scan(&message.ID, &message.TicketID, &message.SenderID, &message.Audience,
			&message.Content, &message.CreatedAt); err != nil {
			return TicketDetail{}, err
		}
		detail.Messages = append(detail.Messages, message)
	}
	if err := rows.Err(); err != nil {
		return TicketDetail{}, err
	}
	return detail, nil
}
