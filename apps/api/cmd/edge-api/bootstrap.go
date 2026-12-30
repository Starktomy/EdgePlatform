package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var dbIdentPattern = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$`)

func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func envSecret(valueEnv, fileEnv string) (string, error) {
	if path := strings.TrimSpace(os.Getenv(fileEnv)); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		pw := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
		if pw == "" || strings.ContainsAny(pw, "\r\n\x00") {
			return "", errors.New("invalid password in " + fileEnv)
		}
		return pw, nil
	}
	pw := os.Getenv(valueEnv)
	if pw != "" && strings.ContainsAny(pw, "\r\n\x00") {
		return "", errors.New("invalid password in " + valueEnv)
	}
	return pw, nil
}

func parseRouteGatewayV4(content string) (netip.Addr, bool) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		raw, err := hex.DecodeString(fields[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		// /proc/net/route stores IPv4 gateways in host byte order (little-endian on x86_64/arm64).
		ip := netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]})
		if ip.IsValid() && !ip.IsUnspecified() {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

func detectDefaultGatewayV4() (netip.Addr, bool) {
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return netip.Addr{}, false
	}
	return parseRouteGatewayV4(string(raw))
}

func bootstrapTrustedProxies() ([]netip.Addr, error) {
	raw := strings.TrimSpace(os.Getenv("EDGE_TRUSTED_PROXY_IPS"))
	if raw != "" {
		var out []netip.Addr
		seen := map[netip.Addr]bool{}
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			ip, err := netip.ParseAddr(part)
			if err != nil || ip.Is4In6() || ip.Zone() != "" {
				return nil, errors.New("invalid EDGE_TRUSTED_PROXY_IPS entry")
			}
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("EDGE_TRUSTED_PROXY_IPS cannot be empty")
		}
		return out, nil
	}
	out := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	if gw, ok := detectDefaultGatewayV4(); ok && gw != out[0] {
		out = append(out, gw)
	}
	return out, nil
}

func generateMachineCA(now time.Time) (certPEM, keyPEM []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "EdgePlatform Machine CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now}); err != nil {
		return nil, nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return certPEM, keyPEM, nil
}

func syncSecretFile(path string, data []byte, mode os.FileMode) error {
	if cur, err := os.ReadFile(path); err == nil && string(cur) == string(data) {
		return nil
	}
	return writeAtomicFile(path, data, mode)
}

func bootstrapDeployment(apiDir, migrationsDir, staticRoot string) error {
	serverPath := filepath.Join(apiDir, "server.json")
	if _, err := os.Stat(serverPath); err == nil {
		if pw, pwErr := envSecret("EDGE_DB_PASSWORD", "EDGE_DB_PASSWORD_FILE"); pwErr != nil {
			return pwErr
		} else if pw != "" {
			migrPW, mErr := envSecret("EDGE_DB_MIGRATOR_PASSWORD", "EDGE_DB_MIGRATOR_PASSWORD_FILE")
			if mErr != nil {
				return mErr
			}
			if migrPW == "" {
				migrPW = pw
			}
			if err := syncSecretFile(filepath.Join(apiDir, "db-password"), []byte(pw+"\n"), 0400); err != nil {
				return err
			}
			if err := syncSecretFile(filepath.Join(migrationsDir, "db-password"), []byte(migrPW+"\n"), 0400); err != nil {
				return err
			}
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dbName := strings.TrimSpace(os.Getenv("EDGE_DB_NAME"))
	if dbName == "" {
		dbName = "edgeplatform"
	}
	dbUser := strings.TrimSpace(os.Getenv("EDGE_DB_USER"))
	if dbUser == "" {
		dbUser = "edge_service"
	}
	migratorUser := strings.TrimSpace(os.Getenv("EDGE_DB_MIGRATOR_USER"))
	if migratorUser == "" {
		migratorUser = dbUser
	}
	for _, ident := range []string{dbName, dbUser, migratorUser} {
		if !dbIdentPattern.MatchString(ident) {
			return errors.New("invalid database or user identifier")
		}
	}
	if strings.EqualFold(dbUser, "root") || strings.EqualFold(migratorUser, "root") {
		return errors.New("database accounts must not be root")
	}
	servicePW, err := envSecret("EDGE_DB_PASSWORD", "EDGE_DB_PASSWORD_FILE")
	if err != nil {
		return err
	}
	migratorPW, err := envSecret("EDGE_DB_MIGRATOR_PASSWORD", "EDGE_DB_MIGRATOR_PASSWORD_FILE")
	if err != nil {
		return err
	}
	if migratorPW == "" {
		migratorPW = servicePW
	}
	socket := strings.TrimSpace(os.Getenv("EDGE_DB_SOCKET"))
	host := strings.ToLower(strings.TrimSpace(os.Getenv("EDGE_DB_HOST")))
	port := strings.TrimSpace(os.Getenv("EDGE_DB_PORT"))
	if port == "" {
		port = "3306"
	}
	tlsMode := strings.ToLower(strings.TrimSpace(os.Getenv("EDGE_DB_TLS")))
	if socket == "" {
		if host == "" {
			return errors.New("EDGE_DB_HOST is required for TCP database bootstrap")
		}
		if servicePW == "" {
			return errors.New("EDGE_DB_PASSWORD or EDGE_DB_PASSWORD_FILE is required for TCP database bootstrap")
		}
	}
	proxies, err := bootstrapTrustedProxies()
	if err != nil {
		return err
	}

	clusterDir := filepath.Join(apiDir, "cluster")
	if err := os.MkdirAll(clusterDir, 0750); err != nil {
		return err
	}
	for _, name := range []string{"web.key", "control.key"} {
		raw := make([]byte, 48)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		encoded := []byte(base64.RawURLEncoding.EncodeToString(raw) + "\n")
		if err := writeAtomicFile(filepath.Join(clusterDir, name), encoded, 0400); err != nil {
			return err
		}
	}
	caCert, caKey, err := generateMachineCA(time.Now())
	if err != nil {
		return err
	}
	if err := writeAtomicFile(filepath.Join(clusterDir, "machine-ca.pem"), caCert, 0640); err != nil {
		return err
	}
	if err := writeAtomicFile(filepath.Join(clusterDir, "machine-ca.key"), caKey, 0400); err != nil {
		return err
	}

	apiPWPath := filepath.Join(apiDir, "db-password")
	migrPWPath := filepath.Join(migrationsDir, "db-password")
	if err := writeAtomicFile(apiPWPath, []byte(servicePW+"\n"), 0400); err != nil {
		return err
	}
	if err := writeAtomicFile(migrPWPath, []byte(migratorPW+"\n"), 0400); err != nil {
		return err
	}

	dbCfg := databaseConfig{Name: dbName, User: dbUser, PasswordFile: apiPWPath, Socket: socket, TLS: tlsMode}
	migrCfg := databaseConfig{Name: dbName, User: migratorUser, PasswordFile: migrPWPath, Socket: socket, TLS: tlsMode}
	if caSrc := strings.TrimSpace(os.Getenv("EDGE_DB_CA_FILE")); caSrc != "" && socket == "" {
		rawCA, err := os.ReadFile(caSrc)
		if err != nil || len(rawCA) > 1<<20 || strings.Contains(string(rawCA), "PRIVATE KEY") {
			return errors.New("invalid EDGE_DB_CA_FILE")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(rawCA) {
			return errors.New("EDGE_DB_CA_FILE contains no valid certificates")
		}
		apiCA := filepath.Join(apiDir, "db-ca.pem")
		migrCA := filepath.Join(migrationsDir, "db-ca.pem")
		if err := writeAtomicFile(apiCA, rawCA, 0640); err != nil {
			return err
		}
		if err := writeAtomicFile(migrCA, rawCA, 0640); err != nil {
			return err
		}
		dbCfg.CAFile = apiCA
		migrCfg.CAFile = migrCA
	}
	// Validate database options before committing server.json.
	checkDB := dbCfg
	if socket == "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return errors.New("invalid EDGE_DB_PORT")
		}
		checkDB.Address = host + ":" + port
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			checkDB.Address = "[" + host + "]:" + port
		}
	}
	if _, err := checkDB.options(); err != nil {
		return err
	}

	plain := false
	clusterID := make([]byte, 32)
	if _, err := rand.Read(clusterID); err != nil {
		return err
	}
	ctrlMap := map[string]any{
		"managed":     true,
		"listen":      "0.0.0.0:7443",
		"ca_file":     filepath.Join(clusterDir, "machine-ca.pem"),
		"ca_key_file": filepath.Join(clusterDir, "machine-ca.key"),
	}
	if info, err := os.Stat(filepath.Join(staticRoot, "install-node.sh")); err == nil && info.Mode().IsRegular() {
		ctrlMap["node_installer"] = filepath.Join(staticRoot, "install-node.sh")
	}
	if info, err := os.Stat(filepath.Join(staticRoot, "install-node-alpine.sh")); err == nil && info.Mode().IsRegular() {
		ctrlMap["alpine_installer"] = filepath.Join(staticRoot, "install-node-alpine.sh")
	}
	dbJSONMap := func(c databaseConfig) map[string]any {
		m := map[string]any{
			"name":          c.Name,
			"user":          c.User,
			"password_file": c.PasswordFile,
		}
		if c.Socket != "" {
			m["socket"] = c.Socket
		}
		if c.CAFile != "" {
			m["ca_file"] = c.CAFile
		}
		return m
	}
	siteJSONMap := func(listen, dir string) map[string]any {
		return map[string]any{
			"listen":            listen,
			"tls":               plain,
			"static_dir":        dir,
			"trusted_proxy_ips": proxies,
		}
	}
	srvMap := map[string]any{
		"cluster_id":          hex.EncodeToString(clusterID),
		"database":            dbJSONMap(dbCfg),
		"portal":              siteJSONMap("0.0.0.0:8080", filepath.Join(staticRoot, "portal")),
		"console":             siteJSONMap("0.0.0.0:8081", filepath.Join(staticRoot, "console")),
		"control":             ctrlMap,
		"control_secret_file": filepath.Join(clusterDir, "control.key"),
		"web_secret_file":     filepath.Join(clusterDir, "web.key"),
	}
	migrJSON, err := json.MarshalIndent(map[string]any{"database": dbJSONMap(migrCfg)}, "", "  ")
	if err != nil {
		return err
	}
	srvJSON, err := json.MarshalIndent(srvMap, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomicFile(filepath.Join(migrationsDir, "migrate.json"), append(migrJSON, '\n'), 0640); err != nil {
		return err
	}
	return writeAtomicFile(serverPath, append(srvJSON, '\n'), 0640)
}
