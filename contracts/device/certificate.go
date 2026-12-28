package device

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"
)

// CheckServerCertificate validates the packaged leaf, private key, ordered
// intermediate signatures and host coverage. Trust roots remain a client policy.
func CheckServerCertificate(chain, key, fingerprint []byte, hosts []string, now time.Time) (*x509.Certificate, error) {
	invalid := errors.New("invalid server certificate package")
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil || len(pair.Certificate) == 0 || len(pair.Certificate) > 16 || len(hosts) == 0 {
		return nil, invalid
	}
	digest := sha256.Sum256(pair.Certificate[0])
	if !bytes.Equal(digest[:], fingerprint) {
		return nil, invalid
	}
	var leaf, previous *x509.Certificate
	for i, raw := range pair.Certificate {
		cert, err := x509.ParseCertificate(raw)
		if err != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return nil, invalid
		}
		if i == 0 {
			leaf = cert
		} else if previous.CheckSignatureFrom(cert) != nil {
			return nil, invalid
		}
		previous = cert
	}
	if leaf.IsCA {
		return nil, invalid
	}
	if len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) > 0 {
		server := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageAny || usage == x509.ExtKeyUsageServerAuth {
				server = true
			}
		}
		if !server {
			return nil, invalid
		}
	}
	for _, name := range hosts {
		if name == "" || leaf.VerifyHostname(name) != nil {
			return nil, invalid
		}
	}
	return leaf, nil
}
