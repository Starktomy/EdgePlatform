// Package challengemail delivers identity challenges over implicit TLS SMTP.
package challengemail

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"edge.local/platform/apps/api/internal/privatefile"
)

// Config describes a submission server (typically host:465) and a bare sender
// address. Set both authentication fields for an AUTH PLAIN relay.
type Config struct {
	Address      string `json:"address"`
	From         string `json:"from"`
	Username     string `json:"username"`
	PasswordFile string `json:"password_file"`
}

// New creates a fixed sender for legacy file-based configurations.
func New(c Config) (func(context.Context, string, string, string) error, error) {
	password, err := PasswordFromFile(c)
	if err != nil {
		return nil, err
	}
	return NewWithPassword(c, password)
}

// NewWithPassword creates a sender from a password already held by the
// settings store. PasswordFile is ignored so callers can keep secrets out of
// the long-lived service configuration.
func NewWithPassword(c Config, password string) (func(context.Context, string, string, string) error, error) {
	return newSenderWithPassword(c, password, nil)
}

// ValidateConfig checks the SMTP endpoint and credentials without opening a
// network connection. It is used before encrypted settings are committed.
func ValidateConfig(c Config, password string) error {
	_, _, err := senderParts(c, password)
	return err
}

// PasswordFromFile reads the legacy deployment secret so it can be imported
// into the encrypted platform settings store during the first startup.
func PasswordFromFile(c Config) (string, error) {
	if c.Username == "" && c.PasswordFile == "" {
		return "", nil
	}
	if (c.Username == "") != (c.PasswordFile == "") || strings.ContainsAny(c.Username, "\r\n\x00") {
		return "", errors.New("SMTP authentication requires a username and password file")
	}
	raw, err := privatefile.Read(c.PasswordFile)
	if err != nil {
		return "", errors.New("cannot load private SMTP password file")
	}
	password := strings.TrimSuffix(string(raw), "\r\n")
	if len(password) == len(raw) {
		password = strings.TrimSuffix(password, "\n")
	}
	clear(raw)
	if strings.TrimSpace(password) == "" || strings.ContainsAny(password, "\r\n\x00") {
		return "", errors.New("invalid SMTP password file contents")
	}
	return password, nil
}

func senderParts(c Config, password string) (string, smtp.Auth, error) {
	host, port, err := net.SplitHostPort(c.Address)
	p, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || p == 0 || host == "" || strings.ContainsAny(host, " \t\n\r\x00/@\\") {
		return "", nil, errors.New("invalid SMTP host or port")
	}
	if !mailbox(c.From) {
		return "", nil, errors.New("invalid SMTP sender")
	}
	if strings.ContainsAny(c.Username, "\r\n\x00") || c.Username == "" && password != "" {
		return "", nil, errors.New("SMTP authentication requires a username and password")
	}
	var auth smtp.Auth
	if c.Username != "" {
		if strings.TrimSpace(password) == "" || strings.ContainsAny(password, "\r\n\x00") {
			return "", nil, errors.New("invalid SMTP password contents")
		}
		auth = smtp.PlainAuth("", c.Username, password, host)
	}
	return host, auth, nil
}

func newSender(c Config, roots *x509.CertPool) (func(context.Context, string, string, string) error, error) {
	password, err := PasswordFromFile(c)
	if err != nil {
		return nil, err
	}
	return newSenderWithPassword(c, password, roots)
}

func newSenderWithPassword(c Config, password string, roots *x509.CertPool) (func(context.Context, string, string, string) error, error) {
	host, auth, err := senderParts(c, password)
	if err != nil {
		return nil, err
	}
	dialer := tls.Dialer{Config: &tls.Config{
		ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12,
	}}
	return func(ctx context.Context, to, purpose, code string) error {
		var action string
		switch purpose {
		case "register":
			action = "客户注册"
		case "recover":
			action = "客户找回密码"
		case "password_changed":
			action = "账户密码已修改"
		case "customer_mfa":
			action = "客户登录"
		case "customer_mfa_enable", "staff_mfa_enable":
			action = "开启登录二次验证"
		case "customer_mfa_disable", "staff_mfa_disable":
			action = "关闭登录二次验证"
		case "smtp_test":
			action = "SMTP 测试邮件"
		case "staff_mfa":
			action = "员工登录"
		default:
			return errors.New("unknown verification purpose")
		}
		validCode := len(code) == 6 && strings.Trim(code, "0123456789") == ""
		if purpose == "password_changed" || purpose == "smtp_test" {
			validCode = code == ""
		}
		if !mailbox(to) || !validCode {
			return errors.New("invalid verification mail")
		}

		// The same budget covers DNS, TLS, the greeting and every SMTP command.
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		conn, err := dialer.DialContext(ctx, "tcp", c.Address)
		if err == nil {
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
			defer stop()
			err = deliver(conn, host, auth, c.From, to, action, code)
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Relay responses can echo either credentials or the submitted message.
			return errors.New("verification mail delivery failed")
		}
		return nil
	}, nil
}

// Dispatcher lets all request handlers share a sender while the control plane
// refreshes encrypted settings without restarting the API process.
type Dispatcher struct {
	mu     sync.RWMutex
	sender func(context.Context, string, string, string) error
}

func NewDispatcher() *Dispatcher { return &Dispatcher{} }

func (d *Dispatcher) Set(c Config, password string) error {
	sender, err := newSenderWithPassword(c, password, nil)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.sender = sender
	d.mu.Unlock()
	return nil
}

func (d *Dispatcher) SetFromFile(c Config) error {
	password, err := PasswordFromFile(c)
	if err != nil {
		return err
	}
	return d.Set(c, password)
}

func (d *Dispatcher) Send(ctx context.Context, to, purpose, code string) error {
	d.mu.RLock()
	sender := d.sender
	d.mu.RUnlock()
	if sender == nil {
		return errors.New("SMTP is not configured")
	}
	return sender(ctx, to, purpose, code)
}

func mailbox(value string) bool {
	if len(value) > 254 || strings.ContainsAny(value, "\x00\r\n<>\"\\") {
		return false
	}
	addr, err := mail.ParseAddress(value)
	local, domain, _ := strings.Cut(value, "@")
	return err == nil && addr.Address == value && len(local) <= 64 && strings.Contains(domain, ".")
}

func deliver(conn net.Conn, host string, auth smtp.Auth, from, to, action, code string) error {
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	if auth != nil {
		ok, methods := client.Extension("AUTH")
		if !ok || !slices.Contains(strings.Fields(strings.ToUpper(methods)), "PLAIN") {
			return errors.New("SMTP server does not support AUTH PLAIN")
		}
		if err := client.Auth(auth); err != nil {
			return err
		}
	}
	if strings.ContainsFunc(from+to, func(r rune) bool { return r > 127 }) {
		if ok, _ := client.Extension("SMTPUTF8"); !ok {
			return errors.New("SMTP server does not support international mailboxes")
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	data, err := client.Data()
	if err != nil {
		return err
	}
	if err := writeMessage(data, from, to, action, code); err != nil {
		return err
	}
	if err := data.Close(); err != nil {
		return err
	}
	// A final 250 after DATA means the relay accepted the challenge, even if
	// the connection drops during QUIT. Invalidation here would break login.
	_ = client.Quit()
	return nil
}

func writeMessage(w io.Writer, from, to, action, code string) error {
	_, domain, _ := strings.Cut(from, "@")
	subject := "EdgePlatform " + action
	if code != "" {
		subject += "验证码"
	}
	_, err := fmt.Fprintf(w, "Date: %s\r\nMessage-ID: <%s@%s>\r\nFrom: EdgePlatform <%s>\r\nTo: <%s>\r\n"+
		"Subject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n"+
		"Content-Transfer-Encoding: quoted-printable\r\n\r\n",
		time.Now().UTC().Format(time.RFC1123Z), rand.Text(), domain, from, to,
		mime.QEncoding.Encode("UTF-8", subject))
	if err != nil {
		return err
	}
	body := quotedprintable.NewWriter(w)
	if code == "" {
		text := "你的 EdgePlatform 账户密码已修改，所有已有登录会话均已退出。若非本人操作，请立即从客户工作台找回密码并联系支持人员。"
		if action == "SMTP 测试邮件" {
			text = "这是你在 EdgePlatform 平台设置中发起的 SMTP 测试邮件。收到这封邮件表示当前邮箱可接收来自该中继的邮件。"
		}
		if _, err = fmt.Fprint(body, text+"\r\n"); err != nil {
			return err
		}
		return body.Close()
	}
	if _, err = fmt.Fprintf(body, "你的 EdgePlatform %s验证码为\r\n\r\n%s\r\n\r\n验证码在 5 分钟内有效，请勿转发。如非本人操作，请忽略此邮件。\r\n", action, code); err != nil {
		return err
	}
	return body.Close()
}
