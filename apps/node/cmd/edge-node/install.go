package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"edge.local/platform/contracts/netpolicy"
	"golang.org/x/sys/unix"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

var (
	versionPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
	tokenPattern         = regexp.MustCompile(`^[-_a-zA-Z0-9]{43}$`)
	machineIDHexPattern  = regexp.MustCompile(`^[a-f0-9]{32}$`)
	updateChannelPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,48}$`)
	updateURLPattern     = regexp.MustCompile(`^https://[a-zA-Z0-9_.:-]+(/[a-zA-Z0-9._-]+)*$`)
)

func readProtectedFile(path string, public bool) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	mask := uint32(0o077)
	if public {
		mask = 0o022
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != os.Geteuid() || st.Size <= 0 || st.Size > 65536 || st.Mode&mask != 0 {
		return nil, fmt.Errorf("unsafe input file: %s", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(data) == 0 || len(data) > 65536 {
		return nil, fmt.Errorf("unsafe input file: %s", path)
	}
	return data, nil
}

func validatePublicCertPEM(data []byte) error {
	if bytes.Contains(data, []byte("PRIVATE KEY")) {
		return errors.New("never copy private key material to a node")
	}
	count := 0
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return errors.New("expected CERTIFICATE PEM block")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("invalid CA certificate: %w", err)
		}
		count++
	}
	if count == 0 {
		return errors.New("missing CA certificate PEM")
	}
	return nil
}

func validateEnrollmentToken(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if !tokenPattern.Match(trimmed) {
		return nil, errors.New("expected a valid one-time enrollment token")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(string(trimmed))
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != string(trimmed) {
		return nil, errors.New("expected a valid one-time enrollment token")
	}
	return trimmed, nil
}

func promptHiddenToken() ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/tty for hidden token prompt: %w", err)
	}
	defer tty.Close()
	fd := int(tty.Fd())
	orig, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	noEcho := *orig
	noEcho.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &noEcho); err != nil {
		return nil, err
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, orig) }()
	_, _ = tty.WriteString("One-time enrollment token (hidden): ")
	reader := bufio.NewReader(tty)
	line, err := reader.ReadBytes('\n')
	_, _ = tty.WriteString("\n")
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return validateEnrollmentToken(line)
}

func normalizeAddrPort(v string) (string, error) {
	ap, err := netip.ParseAddrPort(v)
	if err != nil || ap.Addr().Zone() != "" || ap.Addr().Is4In6() || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() || ap.Port() == 0 {
		return "", fmt.Errorf("expected IP:port or [IPv6]:port, got %q", v)
	}
	return ap.String(), nil
}

func normalizeCDNListen(v string) (string, error) {
	values := strings.Split(v, ",")
	if len(values) > 8 {
		return "", errors.New("at most eight CDN listeners")
	}
	var port uint16
	seen := map[netip.Addr]bool{}
	for i, item := range values {
		ap, err := netip.ParseAddrPort(item)
		if err != nil || ap.Addr().Zone() != "" || ap.Addr().Is4In6() || ap.Addr().IsMulticast() || ap.Port() == 0 ||
			port != 0 && port != ap.Port() || seen[ap.Addr()] || len(values) > 1 && ap.Addr().IsUnspecified() {
			return "", fmt.Errorf("expected unique CDN IPs on a common port, got %q", item)
		}
		seen[ap.Addr()] = true
		values[i] = ap.String()
		port = ap.Port()
	}
	return strings.Join(values, ","), nil
}

// Probe the complete set before consuming an enrollment token. The worker's
// own bind is still authoritative if another process takes a port later.
func checkCDNListen(address string, http3 bool) error {
	normalized, err := normalizeCDNListen(address)
	if err != nil {
		return err
	}
	for _, addr := range strings.Split(normalized, ",") {
		tcp, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("CDN TCP listener unavailable: %w", err)
		}
		defer tcp.Close()
		if http3 {
			udp, err := net.ListenPacket("udp", addr)
			if err != nil {
				return fmt.Errorf("CDN HTTP/3 UDP listener unavailable: %w", err)
			}
			defer udp.Close()
		}
	}
	return nil
}

func validatePublicOriginAddr(v string) error {
	ap, err := netip.ParseAddrPort(v)
	if err != nil || ap.Port() == 0 || !netpolicy.PublicIP(ap.Addr()) {
		return errors.New("use a permitted public origin on a different machine")
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func extractVerifiedArchive(archivePath, expectedDigest, expectedPrefix, destDir string) (string, error) {
	actualDigest, err := fileSHA256(archivePath)
	if err != nil {
		return "", err
	}
	if actualDigest != expectedDigest {
		return "", errors.New("release digest mismatch")
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		clean := filepath.Clean(hdr.Name)
		if clean == "." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") {
			return "", fmt.Errorf("unsafe archive path %q", hdr.Name)
		}
		parts := strings.Split(clean, "/")
		if parts[0] != expectedPrefix {
			return "", fmt.Errorf("unexpected archive prefix %q", parts[0])
		}
		target := filepath.Join(destDir, clean)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return "", err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return "", err
			}
			mode := os.FileMode(hdr.Mode) & 0o777
			if mode == 0 {
				mode = 0o644
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if err != nil {
				return "", err
			}
			_, copyErr := io.CopyN(out, tr, hdr.Size)
			closeErr := out.Close()
			if copyErr != nil {
				return "", copyErr
			}
			if closeErr != nil {
				return "", closeErr
			}
		default:
			return "", fmt.Errorf("unsupported archive entry type %d for %s", hdr.Typeflag, hdr.Name)
		}
	}
	releaseDir := filepath.Join(destDir, expectedPrefix)
	sumsRaw, err := os.ReadFile(filepath.Join(releaseDir, "SHA256SUMS"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(sumsRaw)), "\n") {
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "  ", 2)
		if len(fields) != 2 || len(fields[0]) != 64 {
			return "", errors.New("invalid SHA256SUMS entry")
		}
		rel := filepath.Clean(fields[1])
		if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "..") {
			return "", errors.New("unsafe SHA256SUMS path")
		}
		sum, err := fileSHA256(filepath.Join(releaseDir, rel))
		if err != nil || sum != fields[0] {
			return "", fmt.Errorf("checksum mismatch for %s", rel)
		}
	}
	return releaseDir, nil
}

func ensureEdgeNodeUser() (int, int, error) {
	u, err := user.Lookup("edge-node")
	if err != nil {
		if useradd, lpErr := exec.LookPath("useradd"); lpErr == nil {
			if err := exec.Command(useradd, "--system", "--user-group", "--no-create-home", "--shell", "/sbin/nologin", "edge-node").Run(); err != nil {
				return 0, 0, err
			}
		} else if addgroup, lgErr := exec.LookPath("addgroup"); lgErr == nil {
			adduser, luErr := exec.LookPath("adduser")
			if luErr != nil {
				return 0, 0, luErr
			}
			_ = exec.Command(addgroup, "-S", "edge-node").Run()
			if err := exec.Command(adduser, "-S", "-D", "-H", "-G", "edge-node", "-s", "/sbin/nologin", "edge-node").Run(); err != nil {
				return 0, 0, err
			}
		} else {
			return 0, 0, errors.New("missing useradd or adduser")
		}
		u, err = user.Lookup("edge-node")
		if err != nil {
			return 0, 0, err
		}
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid <= 0 {
		return 0, 0, errors.New("edge-node must have a nonzero UID")
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil || gid <= 0 {
		return 0, 0, errors.New("edge-node must have a nonzero GID")
	}
	return uid, gid, nil
}

func writePrivateOwned(path string, data []byte, uid, gid int, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chown(uid, gid); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Only the enrollment binary, CA and token must be accessible after setuid.
// Mkdir and extraction are both subject to the bootstrap's private umask.
func grantEnrollAccess(workDir, stageParent, stageDir, releaseDir string, gid int) error {
	for _, item := range []struct {
		path string
		mode os.FileMode
	}{
		{workDir, 0710}, {stageParent, 0710}, {stageDir, 0750}, {releaseDir, 0710}, {filepath.Join(releaseDir, "edge-node"), 0750},
	} {
		if err := os.Chown(item.path, 0, gid); err != nil {
			return err
		}
		if err := os.Chmod(item.path, item.mode); err != nil {
			return err
		}
	}
	return nil
}

func runInstall(ctx context.Context, args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("run as root")
	}
	oldMask := unix.Umask(0o077)
	defer unix.Umask(oldMask)
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var archive, archiveSHA, version, endpoints, caPath, tokenFile, modulesRaw, routerID, cdnListen, rootDir string
	var autoURL, autoKey, autoChannel string
	var autoMinSerial int
	var http3, publicEgress bool
	var allowOrigins multiFlag
	fs.StringVar(&archive, "archive", "", "release archive path")
	fs.StringVar(&archiveSHA, "archive-sha256", "", "expected release SHA-256")
	fs.StringVar(&version, "version", "", "release version")
	fs.StringVar(&endpoints, "endpoints", "", "control endpoints")
	fs.StringVar(&caPath, "ca", "", "machine CA PEM path")
	fs.StringVar(&tokenFile, "token-file", "", "enrollment token file")
	fs.StringVar(&modulesRaw, "modules", "", "comma-separated modules: router or access, proxy, cdn")
	fs.StringVar(&routerID, "router-id", "", "IPv4 router ID")
	fs.StringVar(&cdnListen, "cdn-listen", "0.0.0.0:443", "CDN listen IP:port")
	fs.Var(&allowOrigins, "allow-origin", "optional allowed public origin IP:port")
	fs.BoolVar(&http3, "http3", false, "enable HTTP/3")
	fs.BoolVar(&publicEgress, "public-egress", false, "enable public egress for proxy")
	fs.StringVar(&autoURL, "auto-update-url", "", "signed update base URL")
	fs.StringVar(&autoKey, "auto-update-key", "", "signed update public key file")
	fs.StringVar(&autoChannel, "auto-update-channel", "stable", "signed update channel")
	fs.IntVar(&autoMinSerial, "auto-update-min-serial", 1, "minimum release serial")
	fs.StringVar(&rootDir, "root", "/", "system root")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errors.New("invalid install arguments")
	}
	if archive == "" || !versionPattern.MatchString(version) || endpoints == "" {
		return errors.New("missing --archive, --version, or --endpoints")
	}
	if len(archiveSHA) != 64 {
		return errors.New("expected 64-char --archive-sha256")
	}
	for _, o := range allowOrigins {
		norm, err := normalizeAddrPort(o)
		if err != nil {
			return err
		}
		if err := validatePublicOriginAddr(norm); err != nil {
			return err
		}
	}
	var modules []string
	seenMod := map[string]bool{}
	if modulesRaw != "" {
		for _, m := range strings.Split(modulesRaw, ",") {
			if m != "access" && m != "router" && m != "proxy" && m != "cdn" || seenMod[m] {
				return fmt.Errorf("invalid or duplicate module %q", m)
			}
			seenMod[m] = true
			modules = append(modules, m)
		}
	}
	if seenMod["router"] && seenMod["access"] {
		return errors.New("select only one of router and access")
	}
	if seenMod["router"] != (routerID != "") {
		return errors.New("use --router-id only with the router module")
	}
	if seenMod["router"] {
		ip, err := netip.ParseAddr(routerID)
		if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
			return errors.New("set a unique unicast IPv4 --router-id")
		}
	}
	if publicEgress && !seenMod["proxy"] {
		return errors.New("--public-egress needs the proxy module")
	}
	if (cdnListen != "0.0.0.0:443" || len(allowOrigins) > 0 || http3) && !seenMod["cdn"] {
		return errors.New("CDN flags need the cdn module")
	}
	var updateRequested bool
	fs.Visit(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "auto-update-") {
			updateRequested = true
		}
	})
	if updateRequested {
		if autoURL == "" || autoKey == "" || !updateURLPattern.MatchString(autoURL) || !updateChannelPattern.MatchString(autoChannel) || autoMinSerial < 1 || autoMinSerial > 99_999_999_999_999_999 {
			return errors.New("invalid auto-update arguments")
		}
	}

	alpine := false
	if _, err := os.Stat(filepath.Join(rootDir, "etc/alpine-release")); err == nil {
		if _, err := os.Stat(filepath.Join(rootDir, "run/openrc/softlevel")); err == nil {
			alpine = true
		}
	}
	if !alpine {
		if _, err := os.Stat(filepath.Join(rootDir, "run/systemd/system")); err != nil {
			return errors.New("requires Alpine Linux (OpenRC) or a Linux host running systemd")
		}
	} else {
		if err := exec.Command("/usr/bin/unshare", "-m", "true").Run(); err != nil {
			return errors.New("Alpine host lacks mount namespace support (/usr/bin/unshare -m)")
		}
	}

	lockFile, err := os.OpenFile(filepath.Join(rootDir, "run/edge-node-bootstrap.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another node installation is running")
	}

	configDir := filepath.Join(rootDir, "etc/edge-node")
	prefix := filepath.Join(rootDir, "opt/edge-node")
	for _, p := range []string{configDir, filepath.Join(prefix, "current"), filepath.Join(prefix, "releases", version)} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("existing installation at %s", p)
		}
	}

	if seenMod["cdn"] {
		if err := checkCDNListen(cdnListen, http3); err != nil {
			return err
		}
	}

	if seenMod["router"] {
		if alpine {
			if matches, _ := filepath.Glob(filepath.Join(rootDir, "etc/runlevels/*/bird")); len(matches) > 0 {
				return errors.New("distribution bird service is enabled")
			}
		} else if exec.Command("systemctl", "is-active", "--quiet", "bird").Run() == nil {
			return errors.New("distribution bird service is active")
		}
		if procs, err := filepath.Glob("/proc/[0-9]*/exe"); err == nil {
			for _, exeLink := range procs {
				if target, err := os.Readlink(exeLink); err == nil {
					if target == "/usr/sbin/bird" || strings.HasPrefix(target, "/usr/sbin/bird ") {
						return errors.New("running BIRD detected")
					}
				}
			}
		}
	}

	if caPath == "" {
		caPath = "/root/edge-enroll/machine-ca.pem"
	}
	caData, err := readProtectedFile(caPath, true)
	if err != nil {
		return err
	}
	if err := validatePublicCertPEM(caData); err != nil {
		return err
	}

	var tokenData []byte
	defaultTokenPath := "/root/edge-enroll/enrollment.token"
	cleanupDefaultToken := false
	if tokenFile != "" {
		raw, err := readProtectedFile(tokenFile, false)
		if err != nil {
			return err
		}
		tokenData, err = validateEnrollmentToken(raw)
		if err != nil {
			return err
		}
	} else if raw, err := readProtectedFile(defaultTokenPath, false); err == nil {
		tokenData, err = validateEnrollmentToken(raw)
		if err != nil {
			return err
		}
		cleanupDefaultToken = true
	} else {
		tokenData, err = promptHiddenToken()
		if err != nil {
			return err
		}
	}

	var updatePub []byte
	if autoKey != "" {
		updatePub, err = readProtectedFile(autoKey, true)
		if err != nil {
			return err
		}
		help, err := exec.CommandContext(ctx, "openssl", "pkeyutl", "-help").CombinedOutput()
		if err != nil || !bytes.Contains(help, []byte("-rawin")) {
			return errors.New("auto-update requires openssl pkeyutl with -rawin support")
		}
		block, rest := pem.Decode(updatePub)
		if block == nil || block.Type != "PUBLIC KEY" || len(strings.TrimSpace(string(rest))) != 0 {
			return errors.New("invalid --auto-update-key PEM")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return fmt.Errorf("invalid --auto-update-key: %w", err)
		}
		if _, ok := key.(ed25519.PublicKey); !ok {
			return errors.New("auto-update requires an Ed25519 public key")
		}
	}

	arch := runtime.GOARCH
	targetOS := "linux"
	if alpine {
		targetOS = "alpine"
	}
	expectedPrefix := fmt.Sprintf("edge-node-%s-%s", targetOS, arch)
	workDir, err := os.MkdirTemp(filepath.Join(rootDir, "opt"), ".edge-setup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(workDir)
	stageParent, err := os.MkdirTemp(filepath.Join(rootDir, "etc"), ".edge-setup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageParent)

	releaseDir, err := extractVerifiedArchive(archive, archiveSHA, expectedPrefix, workDir)
	if err != nil {
		return err
	}
	uid, gid, err := ensureEdgeNodeUser()
	if err != nil {
		return err
	}
	stageDir := filepath.Join(stageParent, "edge-node")
	if err := os.Mkdir(stageDir, 0o750); err != nil {
		return err
	}
	if err := grantEnrollAccess(workDir, stageParent, stageDir, releaseDir, gid); err != nil {
		return err
	}

	caStage := filepath.Join(stageDir, "machine-ca.pem")
	if err := writePrivateOwned(caStage, caData, 0, gid, 0o640); err != nil {
		return err
	}
	tokenStage := filepath.Join(workDir, "enrollment.token")
	if err := writePrivateOwned(tokenStage, tokenData, uid, gid, 0o400); err != nil {
		return err
	}

	stateDir := filepath.Join(rootDir, "var/lib/edge-node")
	if info, err := os.Lstat(stateDir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return err
		}
		if err := os.Chown(stateDir, uid, gid); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(uid) {
		return errors.New("existing state must be a private directory owned by edge-node")
	}

	enrollCmd := exec.CommandContext(ctx, filepath.Join(releaseDir, "edge-node"), "enroll",
		"--endpoints", endpoints, "--ca", caStage, "--token-file", tokenStage, "--state", stateDir)
	enrollCmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
	}
	out, err := enrollCmd.Output()
	if err != nil {
		return fmt.Errorf("edge-node enroll failed: %w", err)
	}
	machineID := strings.TrimSpace(string(out))
	if !machineIDHexPattern.MatchString(machineID) {
		return errors.New("enrollment did not return a machine identity")
	}

	if seenMod["proxy"] {
		flags := "--allow-target 127.0.0.1:18082"
		if publicEgress {
			flags = "--public-egress"
		}
		if err := writePrivateOwned(filepath.Join(stageDir, "proxy.env"), []byte(fmt.Sprintf("EDGE_PROXY_ARGS=%q\n", flags)), 0, 0, 0o600); err != nil {
			return err
		}
	}
	if seenMod["cdn"] {
		cdnArgs := []string{"--machine", machineID, "--listen", cdnListen}
		for _, o := range allowOrigins {
			norm, _ := normalizeAddrPort(o)
			cdnArgs = append(cdnArgs, "--allow-origin", norm)
		}
		if http3 {
			cdnArgs = append(cdnArgs, "--http3")
		}
		if err := writePrivateOwned(filepath.Join(stageDir, "cdn.env"), []byte(fmt.Sprintf("EDGE_CDN_ARGS=%q\n", strings.Join(cdnArgs, " "))), 0, 0, 0o600); err != nil {
			return err
		}
	}
	if autoURL != "" {
		if err := writePrivateOwned(filepath.Join(stageDir, "update.pub"), updatePub, 0, 0, 0o644); err != nil {
			return err
		}
		updateEnv := fmt.Sprintf("EDGE_UPDATE_URL=%s\nEDGE_UPDATE_CHANNEL=%s\nEDGE_UPDATE_MIN_SERIAL=%d\n", autoURL, autoChannel, autoMinSerial)
		if err := writePrivateOwned(filepath.Join(stageDir, "update.env"), []byte(updateEnv), 0, 0, 0o600); err != nil {
			return err
		}
	}

	if _, err := os.Lstat(configDir); err == nil {
		return errors.New("configuration appeared during bootstrap")
	}
	if err := os.Rename(stageDir, configDir); err != nil {
		return err
	}
	if cleanupDefaultToken {
		_ = os.Remove(defaultTokenPath)
	}

	installCmd := exec.CommandContext(ctx, filepath.Join(releaseDir, "install.sh"), "node", archive, version, prefix)
	installCmd.Stdout = os.Stdout
	installCmd.Stderr = os.Stderr
	installCmd.Env = []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"EDGE_RELEASE_SHA256=" + archiveSHA,
		"EDGE_NODE_MODULES=" + strings.Join(modules, ","),
		"EDGE_ROUTER_ID=" + routerID,
	}
	if rootDir != "/" {
		installCmd.Env = append(installCmd.Env, "EDGE_SYSTEM_ROOT="+rootDir)
	}
	if err := installCmd.Run(); err != nil {
		return err
	}

	if autoURL != "" {
		if alpine {
			periodic := filepath.Join(rootDir, "etc/periodic/daily")
			if err := os.MkdirAll(periodic, 0o755); err != nil {
				return err
			}
			hook := "#!/bin/sh\nset -eu\nexport PATH=/usr/sbin:/usr/bin:/sbin:/bin\nset -a\n. /etc/edge-node/update.env\nset +a\nexec /opt/edge-node/current/auto-update.sh node\n"
			if err := os.WriteFile(filepath.Join(periodic, "edge-node-update"), []byte(hook), 0o700); err != nil {
				return err
			}
		} else {
			if out, err := exec.CommandContext(ctx, "systemctl", "enable", "--now", "edge-update@node.timer").CombinedOutput(); err != nil {
				return fmt.Errorf("node installed but enabling edge-update@node.timer failed: %w: %s", err, bytes.TrimSpace(out))
			}
		}
	}
	fmt.Println("Enrolled machine", machineID)
	return nil
}
