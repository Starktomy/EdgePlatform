// Package identity owns portal and console credentials and database-backed sessions.
package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalid  = errors.New("invalid identity input")
	ErrDenied   = errors.New("authentication denied")
	ErrConflict = errors.New("identity already exists")
	errConfig   = errors.New("identity service is not configured")
)

const (
	customer     = "customer"
	staff        = "staff"
	passwordCost = 12
)

type Service struct {
	db   *sql.DB
	key  []byte
	send func(context.Context, string, string, string) error
}

// New expects an independent random key of at least 32 bytes, shared by all API instances.
func New(db *sql.DB, key []byte, send func(context.Context, string, string, string) error) *Service {
	return &Service{db: db, key: append([]byte(nil), key...), send: send}
}

type LoginResult struct {
	Token                  string `json:"-"`
	ChallengeID, CSRFToken string
	ExpiresAt              time.Time
}

type Principal struct {
	EmailMFA                              bool
	ID, Email, Name, SessionID, CSRFToken string
	Locale                                string
	ProfileVersion                        uint64
	Roles                                 []string
}

func normalizeEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	address, err := mail.ParseAddress(email)
	if err != nil || len(email) > 254 || address.Address != email || strings.ContainsAny(email, "\"\\") {
		return "", ErrInvalid
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || len(local) > 64 || !strings.Contains(domain, ".") {
		return "", ErrInvalid
	}
	for _, part := range strings.Split(domain, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return "", ErrInvalid
		}
		for _, ch := range part {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return "", ErrInvalid
			}
		}
	}
	return email, nil
}

func validPassword(password string) bool {
	return len(password) <= 72 && utf8.RuneCountInString(password) >= 12 && utf8.ValidString(password) && !strings.ContainsRune(password, 0)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// All parts are canonical text without embedded NUL bytes. Each use has a distinct domain.
func (s *Service) mac(purpose string, parts ...string) []byte {
	h := hmac.New(sha256.New, s.key)
	h.Write([]byte(purpose))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return h.Sum(nil)
}

func (s *Service) csrf(audience, token string) string {
	return base64.RawURLEncoding.EncodeToString(s.mac("csrf", audience, token))
}

func insertIdentity(ctx context.Context, tx *sql.Tx, audience, email string, hash []byte) ([]byte, error) {
	id := randomBytes(16)
	_, err := tx.ExecContext(ctx, `INSERT INTO identities(id,audience,email_key,password_hash,auth_epoch,state,created_at)
 VALUES(?,?,?,?,1,'active',UTC_TIMESTAMP(6))`, id, audience, email, hash)
	var duplicate *mysql.MySQLError
	if errors.As(err, &duplicate) && duplicate.Number == 1062 {
		return nil, ErrConflict
	}
	return id, err
}

// CreateStaff is a trusted bootstrap operation. A zero scope denotes a platform grant.
func (s *Service) CreateStaff(ctx context.Context, email, password string) error {
	return s.createStaff(ctx, email, password, "finance")
}

func (s *Service) CreateMachineOperator(ctx context.Context, email, password string) error {
	return s.createStaff(ctx, email, password, "machine")
}

func (s *Service) CreateCDNOperator(ctx context.Context, email, password string) error {
	return s.createStaff(ctx, email, password, "cdn")
}

func (s *Service) CreateCatalogOperator(ctx context.Context, email, password string) error {
	return s.createStaff(ctx, email, password, "catalog")
}

func (s *Service) CreateCustomerOperator(ctx context.Context, email, password string) error {
	return s.createStaff(ctx, email, password, "customers")
}

func (s *Service) CreateSupportOperator(ctx context.Context, email, password string) error {
	return s.createStaff(ctx, email, password, "support")
}

func (s *Service) CreateProxyOperator(ctx context.Context, email, password string) error {
	return s.createStaff(ctx, email, password, "proxy")
}

// CreateSuperadmin is only exposed by trusted staff provisioning. The special
// grant controls network review policy and direct network releases. Unrelated
// product scopes continue to require their own explicit grants.
func (s *Service) CreateSuperadmin(ctx context.Context, email, password string) error {
	return s.createStaff(ctx, email, password, "superadmin")
}

// CreateNetworkOperator grants the narrow BGP planning and release role. It
// does not include finance, proxy, or CDN operator permissions.
func (s *Service) CreateNetworkOperator(ctx context.Context, email, password string) error {
	return s.createStaff(ctx, email, password, "network")
}

// ValidateStaffCredentials checks the same inputs during bootstrap and creation.
// Preflight can run before the service database exists.
func ValidateStaffCredentials(email, password string) (string, error) {
	normalized, err := normalizeEmail(email)
	if err != nil || !validPassword(password) {
		return "", ErrInvalid
	}
	return normalized, nil
}

func (s *Service) createStaff(ctx context.Context, email, password, role string) error {
	return s.ProvisionStaff(ctx, email, password, role, false)
}

// CreateInitialAdmin keeps the grant on the exact connection holding the
// first-install lock, including during writer failover.
func CreateInitialAdmin(ctx context.Context, conn *sql.Conn, login, password string) error {
	return provisionStaff(ctx, conn, login, password, "superadmin", false)
}

type transactionStarter interface {
	BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
}

// ProvisionStaff is only for trusted local provisioning. An explicit email
// factor can be required at creation when the relay is already operational.
func (s *Service) ProvisionStaff(ctx context.Context, email, password, role string, emailMFA bool) error {
	return provisionStaff(ctx, s.db, email, password, role, emailMFA)
}

func provisionStaff(ctx context.Context, db transactionStarter, email, password, role string, emailMFA bool) error {
	switch role {
	case "finance", "machine", "cdn", "catalog", "customers", "support", "proxy", "superadmin", "network":
	default:
		return ErrInvalid
	}
	normalized, err := ValidateStaffCredentials(email, password)
	if err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), passwordCost)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	id, err := insertIdentity(ctx, tx, staff, normalized, hash)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id) VALUES(?,?,'staff',?,?)`, randomBytes(16), id, role, make([]byte, 16))
	if err != nil {
		return err
	}
	if emailMFA {
		if err = addEmailFactor(ctx, tx, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Register consumes the proof and creates the complete workspace in one transaction.
func (s *Service) Register(ctx context.Context, email, password, challengeID, code string) (string, error) {
	email, err := normalizeEmail(email)
	if err != nil || !validPassword(password) {
		return "", ErrInvalid
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), passwordCost)
	if err != nil {
		return "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err = s.consume(ctx, tx, registration, email, challengeID, code); err != nil {
		return "", err
	}
	id, err := insertIdentity(ctx, tx, customer, email, hash)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			// Consuming a valid proof is final even when another request has just registered.
			if commitErr := tx.Commit(); commitErr != nil {
				return "", commitErr
			}
		}
		return "", err
	}
	org, project := randomBytes(16), randomBytes(16)
	_, err = tx.ExecContext(ctx, `INSERT INTO organizations(id,name) VALUES(?,?)`, org, "个人组织")
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO memberships(org_id,user_id,audience,role_key) VALUES(?,?,'customer','owner')`, org, id)
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO projects(id,org_id,name) VALUES(?,?,?)`, project, org, "默认项目")
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO project_roles(org_id,project_id,user_id,role_key) VALUES(?,?,?,'owner')`, org, project, id)
	if err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return hex.EncodeToString(id), nil
}
