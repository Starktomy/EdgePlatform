// Package platformsettings stores operator-controlled platform integrations.
// Secret values are encrypted with the shared control-plane key before they
// reach MariaDB and are never returned by the HTTP API.
package platformsettings

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"edge.local/platform/apps/api/internal/challengemail"
	"edge.local/platform/apps/api/internal/strictjson"
	"github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/chacha20poly1305"
)

const smtpKey = "smtp"
const eventKey = "security_event_dedupe"

var (
	ErrNotConfigured = errors.New("platform SMTP settings are not configured")
	ErrRevision      = errors.New("platform settings revision is stale")
	ErrInvalid       = errors.New("invalid platform settings")
	ErrDelivery      = errors.New("SMTP relay did not accept test message")
)

type SMTPInput struct {
	Address  string `json:"address"`
	From     string `json:"from"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type SMTPView struct {
	Address    string    `json:"address"`
	From       string    `json:"from"`
	Username   string    `json:"username"`
	Configured bool      `json:"configured"`
	Revision   uint64    `json:"revision"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type loadedSMTP struct {
	Config   challengemail.Config
	Password string
	Revision uint64
	Updated  time.Time
}

type persistedSMTP = SMTPInput

type Service struct {
	reloadMu sync.Mutex
	db       *sql.DB
	key      []byte
	apply    func(challengemail.Config, string) error
}

func New(db *sql.DB, key []byte, apply func(challengemail.Config, string) error) (*Service, error) {
	if db == nil || len(key) < 32 {
		return nil, errors.New("platform settings require a database and a 32-byte control key")
	}
	return &Service{db: db, key: append([]byte(nil), key...), apply: apply}, nil
}

func (s *Service) SMTP(ctx context.Context) (SMTPView, error) {
	loaded, err := s.load(ctx)
	if err != nil {
		return SMTPView{}, err
	}
	return loaded.view(), nil
}

func (s *Service) Reload(ctx context.Context) error {
	// A periodic refresh must not overwrite a newer sender applied by a PUT.
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	loaded, err := s.load(ctx)
	if err != nil {
		return err
	}
	return s.applyLoaded(loaded)
}

// InitializeFromFile imports the legacy deployment setting exactly once. A
// concurrent replica that wins the unique key race is then reloaded instead.
func (s *Service) InitializeFromFile(ctx context.Context, config challengemail.Config, actor []byte) error {
	password, err := challengemail.PasswordFromFile(config)
	if err != nil {
		return err
	}
	if err = challengemail.ValidateConfig(config, password); err != nil {
		return err
	}
	value := persistedSMTP{Address: config.Address, From: config.From, Username: config.Username, Password: password}
	sealed, err := s.seal(smtpKey, value)
	if err != nil {
		return err
	}
	if len(actor) != 16 {
		actor = make([]byte, 16)
	}
	if err = s.insert(ctx, smtpKey, actor, sealed); err != nil && !errors.Is(err, ErrRevision) {
		return err
	}
	return s.Reload(ctx)
}

func (s *Service) insert(ctx context.Context, name string, actor, sealed []byte) error {
	id, err := randomID()
	if err != nil {
		return err
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_settings
 (id,setting_key,revision,ciphertext,updated_by,updated_at)
 VALUES(?,?,1,?,?,UTC_TIMESTAMP(6))`, id, name, sealed, actor)
	var duplicate *mysql.MySQLError
	if errors.As(err, &duplicate) && duplicate.Number == 1062 {
		return ErrRevision
	}
	if err != nil {
		return fmt.Errorf("initialize platform setting: %w", err)
	}
	return tx.Commit()
}

// SetSMTP tests delivery before changing the shared configuration. Never hold
// a database transaction open across SMTP. Revision zero is insert-only.
func (s *Service) SetSMTP(ctx context.Context, actor []byte, recipient string, expected uint64, input SMTPInput) (SMTPView, error) {
	if len(actor) != 16 || recipient == "" {
		return SMTPView{}, ErrInvalid
	}
	input.Address = strings.TrimSpace(input.Address)
	input.From = strings.TrimSpace(input.From)
	input.Username = strings.TrimSpace(input.Username)
	if input.Address == "" || input.From == "" || len(input.Address) > 512 || len(input.From) > 254 || len(input.Username) > 254 || len(input.Password) > 512 || strings.ContainsAny(input.Password, "\r\n\x00") {
		return SMTPView{}, ErrInvalid
	}
	current, err := s.load(ctx)
	if err != nil && !errors.Is(err, ErrNotConfigured) {
		return SMTPView{}, err
	}
	if current.Revision != expected || (expected == 0 && err == nil) {
		return SMTPView{}, ErrRevision
	}
	password := input.Password
	if password == "" {
		switch {
		case input.Username == "":
			// Clearing the username intentionally disables relay auth.
		case input.Address == current.Config.Address && input.Username == current.Config.Username && current.Password != "":
			password = current.Password
		default:
			return SMTPView{}, ErrInvalid
		}
	}
	config := challengemail.Config{Address: input.Address, From: input.From, Username: input.Username}
	send, err := challengemail.NewWithPassword(config, password)
	if err != nil {
		return SMTPView{}, ErrInvalid
	}
	input.Password = password
	sealed, err := s.seal(smtpKey, input)
	if err != nil {
		return SMTPView{}, err
	}
	if err = send(ctx, recipient, "smtp_test", ""); err != nil {
		return SMTPView{}, ErrDelivery
	}
	if expected == 0 {
		err = s.insert(ctx, smtpKey, actor, sealed)
	} else {
		err = s.update(ctx, smtpKey, actor, expected, sealed)
	}
	if err != nil {
		return SMTPView{}, err
	}
	if err = s.Reload(ctx); err != nil {
		return SMTPView{}, err
	}
	return s.SMTP(ctx)
}

func (s *Service) update(ctx context.Context, name string, actor []byte, expected uint64, sealed []byte) error {
	next := expected + 1
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE platform_settings
 SET revision=?,ciphertext=?,updated_by=?,updated_at=UTC_TIMESTAMP(6)
 WHERE setting_key=? AND revision=?`, next, sealed, actor, name, expected)
	if err != nil {
		return fmt.Errorf("update platform setting: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return ErrRevision
	}
	return tx.Commit()
}

// Serialize all settings writes with control key activation. A draining
// replica must never write ciphertext encrypted with a retired key.
func (s *Service) beginWrite(ctx context.Context) (*sql.Tx, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	var active []byte
	err = tx.QueryRowContext(ctx, `SELECT digest FROM platform_key_versions
 WHERE purpose='control' AND state='active' LOCK IN SHARE MODE`).Scan(&active)
	digest := sha256.Sum256(s.key)
	if err != nil || !bytes.Equal(active, digest[:]) {
		_ = tx.Rollback()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("active control key changed during SMTP write")
	}
	return tx, nil
}

// SecurityEventKey returns an independent, stable key for deduplicating
// redacted reports. Activation takes the same lock and re-wraps this key.
func SecurityEventKey(ctx context.Context, tx *sql.Tx, control []byte) ([]byte, error) {
	var active []byte
	err := tx.QueryRowContext(ctx, `SELECT digest FROM platform_key_versions WHERE purpose='control' AND state='active' LOCK IN SHARE MODE`).Scan(&active)
	digest := sha256.Sum256(control)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil && !bytes.Equal(active, digest[:]) {
		return nil, errors.New("control key changed during event write")
	}
	const load = `SELECT ciphertext FROM platform_settings WHERE setting_key=?`
	var ciphertext []byte
	err = tx.QueryRowContext(ctx, load, eventKey).Scan(&ciphertext)
	svc := &Service{key: control}
	if errors.Is(err, sql.ErrNoRows) {
		id, seed := make([]byte, 16), make([]byte, 32)
		rand.Read(id)
		rand.Read(seed)
		sealed, err := svc.seal(eventKey, seed)
		clear(seed)
		if err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO platform_settings (id,setting_key,revision,ciphertext,updated_by,updated_at)
 VALUES(?,?,1,?,UNHEX(REPEAT('00',16)),UTC_TIMESTAMP(6)) ON DUPLICATE KEY UPDATE setting_key=setting_key`, id, eventKey, sealed); err != nil {
			return nil, err
		}
		if err = tx.QueryRowContext(ctx, load+" LOCK IN SHARE MODE", eventKey).Scan(&ciphertext); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	var key []byte
	if err = svc.open(eventKey, ciphertext, &key); err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("invalid event key")
	}
	return key, nil
}

// RotateSettings runs under the key ledger lock in the activation transaction.
// Preserve the operator, timestamp and revision of every managed setting.
func RotateSettings(ctx context.Context, tx *sql.Tx, current, next []byte) error {
	if len(current) < 32 || len(next) < 32 {
		return errors.New("invalid control key")
	}
	for _, name := range []string{smtpKey, controlDomainKey, subscriptionDeliveryKey, eventKey} {
		var ciphertext []byte
		err := tx.QueryRowContext(ctx, `SELECT ciphertext FROM platform_settings WHERE setting_key=? FOR UPDATE`, name).Scan(&ciphertext)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		var value json.RawMessage
		if err = (&Service{key: current}).open(name, ciphertext, &value); err != nil {
			return err
		}
		sealed, err := (&Service{key: next}).seal(name, value)
		clear(value)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE platform_settings SET ciphertext=? WHERE setting_key=?`, sealed, name); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) load(ctx context.Context) (loadedSMTP, error) {
	var revision uint64
	var ciphertext []byte
	var updated time.Time
	err := s.db.QueryRowContext(ctx, `SELECT revision,ciphertext,updated_at
 FROM platform_settings WHERE setting_key=?`, smtpKey).Scan(&revision, &ciphertext, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return loadedSMTP{}, ErrNotConfigured
	}
	if err != nil {
		return loadedSMTP{}, fmt.Errorf("read SMTP platform setting: %w", err)
	}
	var value persistedSMTP
	if err = s.open(smtpKey, ciphertext, &value); err != nil {
		return loadedSMTP{}, err
	}
	config := challengemail.Config{Address: value.Address, From: value.From, Username: value.Username}
	if err = challengemail.ValidateConfig(config, value.Password); err != nil {
		return loadedSMTP{}, errors.New("stored SMTP platform setting is invalid")
	}
	return loadedSMTP{Config: config, Password: value.Password, Revision: revision, Updated: updated}, nil
}

func (s *Service) applyLoaded(value loadedSMTP) error {
	if s.apply == nil {
		return nil
	}
	return s.apply(value.Config, value.Password)
}

func (s *Service) seal(name string, value any) ([]byte, error) {
	plain, err := json.Marshal(value)
	if err != nil || len(plain) > 4096 {
		return nil, ErrInvalid
	}
	key := s.derivedKey(name)
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := aead.Seal(nil, nonce, plain, []byte(name))
	out := make([]byte, 1+len(nonce)+len(sealed))
	out[0] = 1
	copy(out[1:], nonce)
	copy(out[1+len(nonce):], sealed)
	clear(plain)
	return out, nil
}

func (s *Service) open(name string, sealed []byte, out any) error {
	if len(sealed) < 1+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead || sealed[0] != 1 {
		return errors.New("invalid encrypted platform setting")
	}
	key := s.derivedKey(name)
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return err
	}
	plain, err := aead.Open(nil, sealed[1:1+chacha20poly1305.NonceSizeX], sealed[1+chacha20poly1305.NonceSizeX:], []byte(name))
	if err != nil {
		return errors.New("cannot decrypt platform setting")
	}
	defer clear(plain)
	if strictjson.Decode(plain, out) != nil {
		return errors.New("invalid platform setting payload")
	}
	return nil
}

func (s *Service) derivedKey(name string) [32]byte {
	hash := sha256.New()
	hash.Write([]byte("edge-platform/settings/" + name + "/v1\x00"))
	hash.Write(s.key)
	var key [32]byte
	copy(key[:], hash.Sum(nil))
	return key
}

func (s loadedSMTP) view() SMTPView {
	return SMTPView{Address: s.Config.Address, From: s.Config.From, Username: s.Config.Username,
		Configured: true, Revision: s.Revision, UpdatedAt: s.Updated}
}

func randomID() ([]byte, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	return id, nil
}
