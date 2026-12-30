// Package machineauth issues short-lived machine credentials and checks their
// current authorization against the authoritative database.
package machineauth

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"slices"
	"time"

	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Service struct {
	db        *sql.DB
	ca        *x509.Certificate
	roots     *x509.CertPool
	signer    crypto.Signer
	endpoints func() []string
}

func New(db *sql.DB, ca *x509.Certificate, signer crypto.Signer, endpoints []string) *Service {
	return NewWithRoots(db, ca, x509.NewCertPool(), signer, endpoints)
}

// NewWithRoots signs new machine credentials with ca while verifying existing
// credentials against the complete trusted bundle. During a CA rotation the
// bundle contains both the new signing CA and each retiring verification CA.
func NewWithRoots(db *sql.DB, ca *x509.Certificate, roots *x509.CertPool, signer crypto.Signer, endpoints []string) *Service {
	fixed := slices.Clone(endpoints)
	return NewWithEndpointSource(db, ca, roots, signer, func() []string { return fixed })
}

// NewWithEndpointSource advertises the current control address on enrollment and renewal.
func NewWithEndpointSource(db *sql.DB, ca *x509.Certificate, roots *x509.CertPool, signer crypto.Signer, endpoints func() []string) *Service {
	if roots == nil {
		roots = x509.NewCertPool()
	}
	if ca != nil {
		roots.AddCert(ca)
	}
	return &Service{db: db, ca: ca, roots: roots, signer: signer, endpoints: endpoints}
}

var (
	invalid     = status.Error(codes.InvalidArgument, "invalid credential request")
	denied      = status.Error(codes.Unauthenticated, "machine authentication failed")
	conflict    = status.Error(codes.AlreadyExists, "credential request conflicts with existing state")
	unavailable = status.Error(codes.Unavailable, "machine credential service unavailable")
)

func validID(id []byte) bool {
	return len(id) == 16 && !bytes.Equal(id, make([]byte, 16))
}

func requestKey(id, der []byte) (ed25519.PublicKey, error) {
	if !validID(id) || len(der) == 0 || len(der) > 4096 {
		return nil, invalid
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.SignatureAlgorithm != x509.PureEd25519 {
		return nil, invalid
	}
	key, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize || csr.CheckSignature() != nil {
		return nil, invalid
	}
	// Discard all requested names, extensions and usages. Only the verified
	// public key is an input to the issuing profile.
	return key, nil
}

type leaf struct {
	cert              *x509.Certificate
	machineID         []byte
	digest, keyDigest [32]byte
}

func (s *Service) verify(der []byte) (*leaf, error) {
	if len(der) == 0 || len(der) > 2048 || s.ca == nil {
		return nil, denied
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert.IsCA || cert.PublicKeyAlgorithm != x509.Ed25519 ||
		cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 1 ||
		cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(cert.UnknownExtKeyUsage) != 0 {
		return nil, denied
	}
	id, err := hex.DecodeString(cert.Subject.CommonName)
	if err != nil || !validID(id) || hex.EncodeToString(id) != cert.Subject.CommonName {
		return nil, denied
	}
	now := time.Now()
	if !now.Before(cert.NotAfter) {
		return nil, denied
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		CurrentTime: now, Roots: s.roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, denied
	}
	return &leaf{cert: cert, machineID: id, digest: sha256.Sum256(der), keyDigest: sha256.Sum256(cert.PublicKey.(ed25519.PublicKey))}, nil
}

func (s *Service) sign(machineID []byte, key ed25519.PublicKey) (*leaf, error) {
	now := time.Now().UTC().Truncate(time.Second)
	if s.ca == nil || !s.ca.IsCA || !s.ca.BasicConstraintsValid || s.signer == nil ||
		now.Before(s.ca.NotBefore) || !now.Before(s.ca.NotAfter) {
		return nil, unavailable
	}
	expires := now.Add(24 * time.Hour)
	if s.ca.NotAfter.Before(expires) {
		expires = s.ca.NotAfter
	}
	template := &x509.Certificate{
		Subject:   pkix.Name{CommonName: hex.EncodeToString(machineID)},
		NotBefore: now, NotAfter: expires,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, s.ca, key, s.signer)
	if err != nil {
		return nil, unavailable
	}
	c, err := s.verify(der)
	if err != nil {
		return nil, unavailable
	}
	return c, nil
}

func (s *Service) response(c *leaf) *pb.Certificate {
	t := c.cert.NotBefore.Add(c.cert.NotAfter.Sub(c.cert.NotBefore) / 2)
	return &pb.Certificate{MachineId: c.machineID, CertificateChainDer: [][]byte{c.cert.Raw},
		Endpoints: slices.Clone(s.endpoints()), RenewAfterUnix: t.Unix()}
}
