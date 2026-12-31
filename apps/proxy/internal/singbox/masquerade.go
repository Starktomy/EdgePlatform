package singbox

import (
	"context"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"syscall"
	"time"

	"edge.local/platform/apps/proxy/internal/egress"
	"edge.local/platform/contracts/policy"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"golang.org/x/sys/unix"
)

const maxMasqueradeBodyBytes = 4 << 20

func newMasquerade(scope *adapter.Scope, state string, m *option.Hysteria2Masquerade, sources egress.Sources) (http.Handler, error) {
	switch m.Type {
	case "string":
		o := m.StringOptions
		if o.StatusCode < 200 || o.StatusCode > 599 {
			return nil, ErrInvalid
		}
		contentType := o.Headers.Build().Get("Content-Type")
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(o.StatusCode)
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, o.Content)
			}
		}), nil
	case "file":
		name := m.FileOptions.Directory
		if !(policy.Masquerade{Type: "file", Directory: name}).Valid() {
			return nil, ErrInvalid
		}
		root, err := os.Open(state)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		site, err := openSitePath(root, "masquerade/"+name, true)
		if err != nil {
			return nil, err
		}
		scope.Add(site.Close)
		return fileSite(site), nil
	case "proxy":
		if !(policy.Masquerade{Type: "proxy", URL: m.ProxyOptions.URL}).Valid() {
			return nil, ErrInvalid
		}
		origin, err := url.Parse(m.ProxyOptions.URL)
		if err != nil {
			return nil, ErrInvalid
		}
		transport := &http.Transport{
			DialContext: sources.Dial, TLSHandshakeTimeout: 5 * time.Second,
			ResponseHeaderTimeout: 5 * time.Second, IdleConnTimeout: 30 * time.Second,
			MaxConnsPerHost: 16, MaxResponseHeaderBytes: 32 << 10,
			DisableCompression: true,
		}
		scope.Add(func() error { transport.CloseIdleConnections(); return nil })
		return proxySite(origin, transport), nil
	default:
		return nil, ErrInvalid
	}
}

// Open every component relative to the previous descriptor. Never follow a
// symlink, including the site name, or block on a special file.
func openSitePath(root *os.File, name string, directory bool) (*os.File, error) {
	raw, err := root.SyscallConn()
	if err != nil {
		return nil, err
	}
	var file *os.File
	var openErr error
	err = raw.Control(func(fd uintptr) {
		parent := int(fd)
		for {
			part, rest, more := strings.Cut(name, "/")
			flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
			if more || directory {
				flags |= unix.O_DIRECTORY
			}
			child, e := unix.Openat(parent, part, flags, 0)
			if parent != int(fd) {
				_ = unix.Close(parent)
			}
			if e != nil {
				openErr = e
				return
			}
			if !more {
				file = os.NewFile(uintptr(child), part)
				return
			}
			parent, name = child, rest
		}
	})
	if err != nil {
		return nil, err
	}
	return file, openErr
}

func sitePath(r *http.Request) (string, bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead || len(r.URL.Path) > 2048 ||
		!strings.HasPrefix(r.URL.Path, "/") || strings.ContainsAny(r.URL.Path, "\\\x00") || strings.Contains(r.URL.Path, "/.") {
		return "", false
	}
	name := r.URL.Path[1:]
	if strings.HasSuffix(name, "/") || name == "" {
		name += "index.html"
	}
	return name, fs.ValidPath(name)
}

func fileSite(site *os.File) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, ok := sitePath(r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		file, err := openSitePath(site, name, false)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
		stat, err := file.Stat()
		if err != nil || !stat.Mode().IsRegular() || stat.Sys().(*syscall.Stat_t).Nlink != 1 {
			http.NotFound(w, r)
			return
		}
		http.ServeContent(w, r, path.Base(name), stat.ModTime(), file)
	})
}

// Only the URL path is public input. No cookies, passwords, request bodies,
// query parameters, forwarded addresses or redirects cross the boundary.
func proxySite(origin *url.URL, transport http.RoundTripper) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := sitePath(r); !ok {
			http.NotFound(w, r)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		target := *origin
		target.Path = strings.TrimSuffix(origin.Path, "/") + r.URL.Path
		target.RawPath = ""
		request := &http.Request{Method: r.Method, URL: &target, Host: origin.Host, Header: make(http.Header)}
		response, err := transport.RoundTrip(request.WithContext(ctx))
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			http.NotFound(w, r)
			return
		}
		for _, key := range []string{"Content-Type", "Content-Language", "Cache-Control", "Last-Modified"} {
			if v := response.Header.Get(key); v != "" {
				w.Header().Set(key, v)
			}
		}
		w.WriteHeader(response.StatusCode)
		if r.Method == http.MethodGet {
			_, _ = io.Copy(w, io.LimitReader(response.Body, maxMasqueradeBodyBytes))
		}
	})
}
