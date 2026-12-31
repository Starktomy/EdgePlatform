package worker

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"edge.local/platform/apps/proxy/internal/egress"
	"edge.local/platform/apps/proxy/internal/limits"
	"golang.org/x/crypto/bcrypt"
)

// One accepted TCP connection has exactly one authentication exchange. An
// HTTP request never becomes a reusable transparent upstream byte stream.
type connection struct {
	client   net.Conn
	upstream net.Conn
	listener net.Listener
	source   netip.Addr
	account  *account
	meter    *usageCounter
	timer    *time.Timer
	cancel   context.CancelFunc
	ctx      context.Context
	rate     *limits.RateLimiter
	release  func()
	once     sync.Once
}

var dummyBcryptHash, _ = bcrypt.GenerateFromPassword([]byte("edge-dummy-password"), bcrypt.DefaultCost)

const forwardIdleTimeout = 5 * time.Minute

func (c *connection) close() {
	c.cancel()
	if c.timer != nil {
		c.timer.Stop()
	}
	_ = c.client.Close()
	if c.upstream != nil {
		_ = c.upstream.Close()
	}
	c.once.Do(func() {
		if c.release != nil {
			c.release()
		}
	})
}

func (w *Worker) accept(l net.Listener) {
	var delay time.Duration
	defer func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		addr := l.Addr().String()
		if w.listeners[addr] == l {
			delete(w.listeners, addr)
			_ = l.Close()
		}
	}()
	for {
		client, err := l.Accept()
		if err != nil {
			var transient net.Error
			if !errors.Is(err, net.ErrClosed) && errors.As(err, &transient) && transient.Temporary() {
				delay = min(time.Second, max(5*time.Millisecond, delay*2))
				time.Sleep(delay)
				w.mu.Lock()
				active := !w.stopped && w.listeners[l.Addr().String()] == l
				w.mu.Unlock()
				if active {
					continue
				}
			}
			return
		}
		delay = 0
		source := connectionSource(client)
		w.mu.Lock()
		preAuth := 0
		sameIP := 0
		for existing := range w.connections {
			if existing.account == nil {
				preAuth++
				if existing.source == source {
					sameIP++
				}
			}
		}
		if w.stopped || len(w.connections) >= 256 || preAuth >= 64 || sameIP >= 16 {
			w.mu.Unlock()
			client.Close()
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		c := &connection{client: client, listener: l, source: source, cancel: cancel, ctx: ctx}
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
	deadline := time.Now().Add(5 * time.Second)
	handshake, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	_ = c.client.SetDeadline(deadline)
	source := c.source
	if !source.IsValid() {
		source = connectionSource(c.client)
	}
	if w.sourceDenied(source) {
		return
	}
	// Limit parser allocation during the untrusted handshake.
	input := &io.LimitedReader{R: c.client, N: 32768}
	reader := bufio.NewReader(input)
	login := func(user, pass string) authDecision {
		if w.sourceDenied(source) {
			return authRejected
		}
		a := cfg.users[user]
		if a == nil || len(pass) == 0 || len(pass) > 72 || !a.valid(time.Now()) || (a.quota != nil && a.quota.Remaining() == 0) {
			select {
			case w.hashing <- struct{}{}:
				_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(pass))
				<-w.hashing
			case <-handshake.Done():
			}
			return authRejected
		}
		select {
		case w.hashing <- struct{}{}:
		case <-handshake.Done():
			return authRejected
		}
		err := bcrypt.CompareHashAndPassword(a.verifier, []byte(pass))
		<-w.hashing
		if err != nil {
			return authRejected
		}
		admission := a.policy
		admission.Binding.Endpoint = cfg.endpoints[protocol]
		release, err := w.limitTable.Acquire(a.principal, admission, source, func() {
			// Interrupt pending dials and downstream reads even during a reload.
			c.cancel()
			_ = c.client.Close()
			w.mu.Lock()
			c.close()
			w.mu.Unlock()
		})
		if err != nil {
			if errors.Is(err, limits.ErrSourceDenied) {
				return authForbidden
			}
			return authLimited
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.config != cfg || w.stopped || !a.valid(time.Now()) || handshake.Err() != nil || w.protocol(c.listener) != protocol {
			release()
			return authRejected
		}
		c.account = a
		c.release = release
		c.rate = limits.NewRateLimiter(a.policy.RateBPS)
		if w.usage != nil {
			c.meter = w.usage.counter(usageKeyForAccount(a))
		}
		w.setExpiry(c, a)
		return authAccepted
	}
	var request *http.Request
	var destination string
	switch protocol {
	case "http":
		var ok bool
		request, ok = w.httpHandshake(reader, c.client, login)
		if !ok {
			return
		}
		destination = request.URL.Host
		if request.Method != "CONNECT" && request.URL.Port() == "" {
			destination = net.JoinHostPort(request.URL.Hostname(), "80")
		}
	case "socks5":
		target, udp, ok := w.socksHandshake(reader, c.client, login)
		if !ok {
			return
		}
		if udp {
			w.serveUDP(ctx, c, cfg.egress.Dial, target)
			return
		}
		destination = target
	default:
		return
	}
	if handshake.Err() != nil {
		return
	}
	cancel()
	input.N = 1<<63 - 1
	var up net.Conn
	var err error
	if w.public {
		up, err = cfg.egress.Dial(ctx, "tcp", destination)
	} else {
		d := net.Dialer{Timeout: 5 * time.Second}
		if cfg.egress.IPv4.IsValid() {
			d.LocalAddr = &net.TCPAddr{IP: net.IP(cfg.egress.IPv4.AsSlice())}
		}
		up, err = d.DialContext(ctx, "tcp4", w.target.String())
	}
	if err != nil {
		denied := errors.Is(err, egress.ErrDenied)
		switch {
		case protocol == "http" && denied:
			refuse(c.client, "403 Forbidden")
		case protocol == "http":
			refuse(c.client, "502 Bad Gateway")
		case denied:
			socksReply(c.client, 2)
		default:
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
	rate := c.rate
	w.mu.Unlock()
	_ = c.client.SetDeadline(time.Now().Add(forwardIdleTimeout))
	_ = up.SetDeadline(time.Now().Add(forwardIdleTimeout))
	upWriter := io.Writer(up)
	downWriter := io.Writer(c.client)
	if c.meter != nil || quota != nil || rate != nil {
		upWriter = countingWriter{writer: up, counter: c.meter, quota: quota, limiter: rate, ctx: ctx, upload: true}
		downWriter = countingWriter{writer: c.client, counter: c.meter, quota: quota, limiter: rate, ctx: ctx}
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
	relayTunnel(c, reader, upWriter, downWriter, forwardIdleTimeout)
}

// Both directions share the same idle clock. A long download must also
// keep the client read side alive. Account and lease expiry remain separate.
type activityWriter struct {
	dst   io.Writer
	timer *time.Timer
	idle  time.Duration
}

func (w activityWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 {
		w.timer.Reset(w.idle)
	}
	return n, err
}

func relayTunnel(c *connection, reader io.Reader, upWriter, downWriter io.Writer, idle time.Duration) {
	up := c.upstream
	_ = c.client.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	timer := time.AfterFunc(idle, func() {
		c.cancel()
		_ = c.client.Close()
		_ = up.Close()
	})
	defer timer.Stop()
	observe := func(dst io.Writer) io.Writer {
		// A rate limiter may split one Copy write across many idle periods.
		// Record each successful socket write, including partial progress.
		if metered, ok := dst.(countingWriter); ok {
			metered.writer = activityWriter{metered.writer, timer, idle}
			return metered
		}
		return activityWriter{dst, timer, idle}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(observe(upWriter), reader)
		if tcp, ok := up.(interface{ CloseWrite() error }); ok {
			_ = tcp.CloseWrite()
		}
	}()
	_, _ = io.Copy(observe(downWriter), up)
	c.cancel()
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

type authDecision uint8

const (
	authRejected authDecision = iota
	authAccepted
	authForbidden
	authLimited
)

type authenticator func(user, pass string) authDecision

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
	if len(auth) != 1 || !strings.EqualFold(scheme, "Basic") || !ok || err != nil {
		refuse(out, "407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"edge-local\"")
		return nil, false
	}
	switch decision := login(user, pass); decision {
	case authAccepted:
	case authForbidden:
		refuse(out, "403 Forbidden")
		return nil, false
	case authLimited:
		refuse(out, "429 Too Many Requests")
		return nil, false
	default:
		refuse(out, "407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"edge-local\"")
		return nil, false
	}
	target := req.URL.Host
	valid := target != "" && !strings.HasSuffix(target, ":") && req.URL.User == nil && req.Host == target &&
		req.URL.Opaque == "" && (w.public || target == w.target.String())
	if req.Method == "CONNECT" {
		valid = valid && req.URL.Port() != "" && req.RequestURI == target && req.ContentLength == 0 && len(req.TransferEncoding) == 0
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

func (w *Worker) socksHandshake(r io.Reader, out io.Writer, login authenticator) (string, bool, bool) {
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
		return "", false, false
	}
	password := false
	for _, m := range read(int(h[1])) {
		password = password || m == 2
	}
	if !password {
		_, _ = out.Write([]byte{5, 255})
		return "", false, false
	}
	if _, err := out.Write([]byte{5, 2}); err != nil {
		return "", false, false
	}
	if v := read(1); v == nil || v[0] != 1 {
		return "", false, false
	}
	username, passwordText := field(), field()
	decision := login(username, passwordText)
	if decision == authRejected {
		_, _ = out.Write([]byte{1, 1})
		return "", false, false
	}
	if _, err := out.Write([]byte{1, 0}); err != nil {
		return "", false, false
	}
	if decision != authAccepted {
		if head := read(4); head != nil && head[0] == 5 {
			switch head[3] {
			case 1:
				_ = read(6)
			case 4:
				_ = read(18)
			case 3:
				if length := read(1); length != nil {
					_ = read(int(length[0]) + 2)
				}
			}
		}
		socksReply(out, 2)
		return "", false, false
	}
	req := read(4)
	if req == nil || req[0] != 5 || req[2] != 0 {
		return "", false, false
	}
	if req[1] != 1 && !(w.public && req[1] == 3) {
		socksReply(out, 7)
		return "", false, false
	}
	if req[1] == 3 {
		source, err := readSOCKSAddress(r, req[3])
		if err != nil {
			socksReply(out, 8)
			return "", false, false
		}
		return source, true, true
	}
	if !w.public && req[3] != 1 {
		socksReply(out, 8)
		return "", false, false
	}
	target, err := readSOCKSAddress(r, req[3])
	if err != nil {
		socksReply(out, 8)
		return "", false, false
	}
	if !w.public && target != w.target.String() {
		socksReply(out, 2)
		return "", false, false
	}
	return target, false, true
}

func readSOCKSAddress(r io.Reader, kind byte) (string, error) {
	var raw [255]byte
	var host string
	switch kind {
	case 1, 4:
		n := 4
		if kind == 4 {
			n = 16
		}
		if _, err := io.ReadFull(r, raw[:n]); err != nil {
			return "", err
		}
		ip, _ := netip.AddrFromSlice(raw[:n])
		host = ip.String()
	case 3:
		if _, err := io.ReadFull(r, raw[:1]); err != nil || raw[0] == 0 {
			return "", egress.ErrDenied
		}
		n := int(raw[0])
		if _, err := io.ReadFull(r, raw[:n]); err != nil {
			return "", err
		}
		host = string(raw[:n])
		if strings.ContainsAny(host, "[]:%") {
			return "", egress.ErrDenied
		}
	default:
		return "", egress.ErrDenied
	}
	if _, err := io.ReadFull(r, raw[:2]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(raw[:2])))), nil
}

func writeSOCKSBind(w io.Writer, addr *net.UDPAddr) bool {
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return false
	}
	ip = ip.Unmap()
	reply := []byte{5, 0, 0}
	if ip.Is4() {
		reply = append(reply, 1)
		ip4 := ip.As4()
		reply = append(reply, ip4[:]...)
	} else if ip.Is6() {
		reply = append(reply, 4)
		ip6 := ip.As16()
		reply = append(reply, ip6[:]...)
	} else {
		return false
	}
	reply = append(reply, byte(addr.Port>>8), byte(addr.Port))
	_, err := w.Write(reply)
	return err == nil
}

func writeUDPToClient(relay *net.UDPConn, destination *net.UDPAddr, packet []byte, c *connection, quota *limits.Quota) bool {
	if c.ctx.Err() != nil {
		return false
	}
	transfer, ok := quota.Reserve(len(packet))
	if !ok {
		return false
	}
	if c.rate != nil {
		if err := c.rate.Wait(c.ctx, len(packet)); err != nil {
			transfer.Finish(0)
			return false
		}
	}
	n, err := relay.WriteToUDP(packet, destination)
	if c.rate != nil && n < len(packet) {
		c.rate.Refund(len(packet) - n)
	}
	if c.meter != nil {
		c.meter.addDownload(n)
	}
	transfer.Finish(n)
	return err == nil && n == len(packet)
}

func parseSOCKSUDP(raw []byte) (string, []byte, error) {
	if len(raw) < 4 || raw[0] != 0 || raw[1] != 0 || raw[2] != 0 {
		return "", nil, egress.ErrDenied
	}
	offset := 4
	var host string
	switch raw[3] {
	case 1:
		if len(raw) < offset+6 {
			return "", nil, egress.ErrDenied
		}
		ip, _ := netip.AddrFromSlice(raw[offset : offset+4])
		host = ip.String()
		offset += 4
	case 4:
		if len(raw) < offset+18 {
			return "", nil, egress.ErrDenied
		}
		ip, _ := netip.AddrFromSlice(raw[offset : offset+16])
		host = ip.String()
		offset += 16
	case 3:
		if len(raw) < offset+1 {
			return "", nil, egress.ErrDenied
		}
		size := int(raw[offset])
		offset++
		if size == 0 || len(raw) < offset+size+2 {
			return "", nil, egress.ErrDenied
		}
		host = string(raw[offset : offset+size])
		if strings.ContainsAny(host, "[]:%") {
			return "", nil, egress.ErrDenied
		}
		offset += size
	default:
		return "", nil, egress.ErrDenied
	}
	port := int(raw[offset])<<8 | int(raw[offset+1])
	offset += 2
	if port == 0 {
		return "", nil, egress.ErrDenied
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), raw[offset:], nil
}

func connectionSource(conn net.Conn) netip.Addr {
	if conn == nil {
		return netip.Addr{}
	}
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		if parsed, valid := netip.AddrFromSlice(addr.IP); valid {
			return parsed.Unmap()
		}
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}
