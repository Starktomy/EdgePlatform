package worker

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// One accepted TCP connection has exactly one authentication exchange. An
// HTTP request never becomes a reusable transparent upstream byte stream.
type connection struct {
	client   net.Conn
	upstream net.Conn
	listener net.Listener
	account  *account
	meter    *usageCounter
	timer    *time.Timer
	cancel   context.CancelFunc
}

func (c *connection) close() {
	c.cancel()
	if c.timer != nil {
		c.timer.Stop()
	}
	_ = c.client.Close()
	if c.upstream != nil {
		_ = c.upstream.Close()
	}
}

func (w *Worker) accept(l net.Listener) {
	for {
		client, err := l.Accept()
		if err != nil {
			return
		}
		w.mu.Lock()
		if w.stopped || len(w.connections) >= 256 {
			w.mu.Unlock()
			client.Close()
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		c := &connection{client: client, listener: l, cancel: cancel}
		w.connections[c] = struct{}{}
		w.mu.Unlock()
		go w.serve(ctx, c)
	}
}

func (w *Worker) serve(ctx context.Context, c *connection) {
	defer func() {
		w.mu.Lock()
		delete(w.connections, c)
		c.close()
		w.mu.Unlock()
	}()
	w.mu.Lock()
	cfg := w.config
	protocol := w.protocol(c.listener)
	w.mu.Unlock()
	if cfg == nil || protocol == "" {
		return
	}
	deadline := time.Now().Add(15 * time.Second)
	handshake, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	_ = c.client.SetDeadline(deadline)
	// Limit parser allocation during the untrusted handshake.
	input := &io.LimitedReader{R: c.client, N: 32768}
	reader := bufio.NewReader(input)
	login := func(user, pass string) bool {
		a := cfg.users[user]
		if a == nil || len(pass) == 0 || len(pass) > 72 || !a.valid(time.Now()) {
			return false
		}
		select {
		case w.hashing <- struct{}{}:
		case <-handshake.Done():
			return false
		}
		err := bcrypt.CompareHashAndPassword(a.verifier, []byte(pass))
		<-w.hashing
		if err != nil {
			return false
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.config != cfg || w.stopped || !a.valid(time.Now()) || handshake.Err() != nil {
			return false
		}
		c.account = a
		if w.usage != nil {
			c.meter = w.usage.counter(usageKeyForAccount(a))
		}
		w.setExpiry(c, a)
		return true
	}
	var request *http.Request
	switch protocol {
	case "http":
		var ok bool
		request, ok = w.httpHandshake(reader, c.client, login)
		if !ok {
			return
		}
	case "socks5":
		if !w.socksHandshake(reader, c.client, login) {
			return
		}
	default:
		return
	}
	if handshake.Err() != nil {
		return
	}
	cancel()
	input.N = 1<<63 - 1
	// Never resolve, dial or follow redirects to a client-provided authority.
	d := net.Dialer{Timeout: 5 * time.Second}
	up, err := d.DialContext(ctx, "tcp4", w.target.String())
	if err != nil {
		if protocol == "http" {
			refuse(c.client, "502 Bad Gateway")
		} else {
			socksReply(c.client, 5)
		}
		return
	}
	w.mu.Lock()
	if ctx.Err() != nil {
		w.mu.Unlock()
		up.Close()
		return
	}
	c.upstream = up
	quota := c.account.quota
	w.mu.Unlock()
	_ = c.client.SetDeadline(time.Time{})
	upWriter := io.Writer(up)
	downWriter := io.Writer(c.client)
	if c.meter != nil {
		upWriter = countingWriter{writer: up, counter: c.meter, quota: quota, upload: true}
		downWriter = countingWriter{writer: c.client, counter: c.meter, quota: quota}
	}
	if protocol == "socks5" {
		if !socksReply(c.client, 0) {
			return
		}
	} else if request.Method == "CONNECT" {
		if _, err := io.WriteString(c.client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
	} else {
		// Write emits origin-form HTTP. Send just this one parsed request,
		// never a pipelined request or the proxy authorization headers.
		_ = c.client.SetReadDeadline(time.Now().Add(30 * time.Second))
		_ = up.SetDeadline(time.Now().Add(30 * time.Second))
		if err := request.Write(upWriter); err != nil {
			return
		}
		_, _ = io.Copy(downWriter, up)
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upWriter, reader)
		_ = up.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(downWriter, up)
	_ = c.client.Close()
	_ = up.Close()
	<-done
}

func (w *Worker) setExpiry(c *connection, a *account) {
	if c.timer != nil {
		c.timer.Stop()
	}
	c.timer = time.AfterFunc(time.Until(a.until), func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if c.account == a && !time.Now().Before(a.until) {
			c.close()
		}
	})
}

func refuse(out io.Writer, status string) {
	_, _ = io.WriteString(out, "HTTP/1.1 "+status+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

type authenticator func(user, pass string) bool

func (w *Worker) httpHandshake(r *bufio.Reader, out io.Writer, login authenticator) (*http.Request, bool) {
	req, err := http.ReadRequest(r)
	if err != nil || req.ProtoMajor != 1 || req.ProtoMinor > 1 {
		refuse(out, "400 Bad Request")
		return nil, false
	}
	auth := req.Header.Values("Proxy-Authorization")
	scheme, token, _ := strings.Cut(req.Header.Get("Proxy-Authorization"), " ")
	data, err := base64.StdEncoding.Strict().DecodeString(token)
	user, pass, ok := strings.Cut(string(data), ":")
	if len(auth) != 1 || !strings.EqualFold(scheme, "Basic") || !ok || err != nil || !login(user, pass) {
		refuse(out, "407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"edge-local\"")
		return nil, false
	}
	target := w.target.String()
	valid := req.URL.User == nil && req.Host == target && req.URL.Host == target && req.URL.Opaque == ""
	if req.Method == "CONNECT" {
		valid = valid && req.RequestURI == target && req.ContentLength == 0 && len(req.TransferEncoding) == 0
	} else {
		valid = valid && req.URL.Scheme == "http" && req.ContentLength >= 0 && len(req.TransferEncoding) == 0 && len(req.Trailer) == 0 && req.Header.Get("Expect") == "" && req.Header.Get("Upgrade") == ""
	}
	if !valid {
		refuse(out, "403 Forbidden")
		return nil, false
	}
	for _, field := range req.Header.Values("Connection") {
		for _, name := range strings.Split(field, ",") {
			req.Header.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Proxy-Authorization", "Authorization", "Proxy-Authenticate", "Proxy-Connection", "Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Expect"} {
		req.Header.Del(name)
	}
	req.Close = true
	return req, true
}

func socksReply(w io.Writer, code byte) bool {
	_, err := w.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err == nil
}

func (w *Worker) socksHandshake(r io.Reader, out io.Writer, login authenticator) bool {
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil
		}
		return b
	}
	field := func() string {
		n := read(1)
		if len(n) != 1 {
			return ""
		}
		return string(read(int(n[0])))
	}
	h := read(2)
	if h == nil || h[0] != 5 {
		return false
	}
	password := false
	for _, m := range read(int(h[1])) {
		password = password || m == 2
	}
	if !password {
		_, _ = out.Write([]byte{5, 255})
		return false
	}
	if _, err := out.Write([]byte{5, 2}); err != nil {
		return false
	}
	if v := read(1); v == nil || v[0] != 1 {
		return false
	}
	username, passwordText := field(), field()
	if !login(username, passwordText) {
		_, _ = out.Write([]byte{1, 1})
		return false
	}
	if _, err := out.Write([]byte{1, 0}); err != nil {
		return false
	}
	req := read(4)
	if req == nil || req[0] != 5 || req[2] != 0 {
		return false
	}
	if req[1] != 1 {
		socksReply(out, 7)
		return false
	}
	if req[3] != 1 {
		socksReply(out, 8)
		return false
	}
	addr := read(6)
	if addr == nil {
		return false
	}
	if [4]byte(addr[:4]) != w.target.Addr().As4() || binary.BigEndian.Uint16(addr[4:]) != w.target.Port() {
		socksReply(out, 2)
		return false
	}
	return true
}
