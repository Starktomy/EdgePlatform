package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"edge.local/platform/contracts/device"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

const rpcTimeout = 5 * time.Second

// Enroll obtains a local identity and returns the machine ID. The token file
// belongs to the caller. Only its digest is kept during the pending request.
func Enroll(ctx context.Context, dir string, addrs []string, caFile, tokenFile string) (string, error) {
	targets, err := endpoints(addrs)
	if err != nil {
		return "", err
	}
	ca, err := os.ReadFile(caFile)
	if err != nil || len(ca) > 128<<10 || !x509.NewCertPool().AppendCertsFromPEM(ca) {
		return "", errors.New("invalid CA file")
	}
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		return "", errors.New("cannot read enrollment token file")
	}
	token, err := base64.RawURLEncoding.Strict().DecodeString(string(bytes.TrimSpace(raw)))
	if err != nil || len(token) != 32 {
		return "", errors.New("invalid enrollment token file")
	}
	s, err := openStore(dir, true)
	if err != nil {
		return "", err
	}
	defer s.dir.Close()
	if len(s.MachineID) != 0 {
		return "", errors.New("already enrolled")
	}
	hash := sha256.Sum256(token)
	if s.Pending == nil {
		pending, err := newApplication()
		if err != nil {
			return "", err
		}
		pending.TokenHash = hash[:]
		s.CA, s.Pending = ca, pending
	} else if !bytes.Equal(s.CA, ca) || !bytes.Equal(s.Pending.TokenHash, hash[:]) {
		return "", errors.New("pending enrollment needs its original CA and token")
	}
	s.Endpoints = targets
	if err := s.save(); err != nil {
		return "", err
	}
	if err := s.exchange(ctx, token); err != nil {
		return "", err
	}
	return hex.EncodeToString(s.MachineID), nil
}

// Renew rotates to a fresh Ed25519 key while authenticating with the current one.
func Renew(ctx context.Context, dir string) (string, error) {
	s, err := openStore(dir, false)
	if err != nil {
		return "", err
	}
	defer s.dir.Close()
	if err := s.renew(ctx); err != nil {
		return "", err
	}
	return hex.EncodeToString(s.MachineID), nil
}

func (s *store) renew(ctx context.Context) error {
	if s.Pending == nil {
		pending, err := newApplication()
		if err != nil {
			return err
		}
		s.Pending = pending
		if err := s.save(); err != nil {
			return err
		}
	}
	return s.exchange(ctx, nil)
}

func (s *state) identity(roots *x509.CertPool) (tls.Certificate, error) {
	var pair tls.Certificate
	leaf, err := x509.ParseCertificate(s.Leaf)
	if err != nil || len(s.Seed) != ed25519.SeedSize || len(s.MachineID) != 16 ||
		leaf.IsCA || leaf.Subject.CommonName != hex.EncodeToString(s.MachineID) ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 ||
		leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 ||
		s.RenewAfter >= leaf.NotAfter.Unix() {
		return pair, errState
	}
	key := ed25519.NewKeyFromSeed(s.Seed)
	if !key.Public().(ed25519.PublicKey).Equal(leaf.PublicKey) {
		return pair, errState
	}
	opts := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if _, err = leaf.Verify(opts); err != nil {
		return pair, errors.New("invalid or expired node certificate")
	}
	pair = tls.Certificate{Certificate: [][]byte{s.Leaf}, PrivateKey: key, Leaf: leaf}
	return pair, nil
}

func (s *state) roots() (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(s.CA) {
		return nil, errState
	}
	return roots, nil
}

func (s *state) connect(target string, enrolling bool) (*grpc.ClientConn, error) {
	roots, err := s.roots()
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return nil, errState
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: host}
	if !enrolling {
		pair, err := s.identity(roots)
		if err != nil {
			return nil, err
		}
		config.Certificates = []tls.Certificate{pair}
	}
	return grpc.NewClient("passthrough:///"+target,
		grpc.WithNoProxy(), grpc.WithTransportCredentials(credentials.NewTLS(config)),
		grpc.WithDisableRetry(), grpc.WithDisableServiceConfig(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(256<<10), grpc.MaxCallSendMsgSize(256<<10)))
}

func (s *store) exchange(ctx context.Context, token []byte) error {
	p := s.Pending
	var last error
	// Two passes allow a lost reply to be recovered even with one endpoint.
	for pass := 0; pass < 2; pass++ {
		if pass != 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(300 * time.Millisecond):
			}
		}
		for _, addr := range s.Endpoints {
			if err := ctx.Err(); err != nil {
				return err
			}
			conn, err := s.connect(addr, token != nil)
			if err != nil {
				return err
			}
			client := pb.NewMachineControlClient(conn)
			attempt, cancel := context.WithTimeout(ctx, rpcTimeout)
			var issued *pb.Certificate
			if token != nil {
				proof := ed25519.Sign(ed25519.NewKeyFromSeed(p.Seed), device.EnrollmentProof(token, p.ID, p.CSR))
				issued, err = client.Enroll(attempt, &pb.Enrollment{Token: token, EnrollmentId: p.ID, CsrDer: p.CSR, Proof: proof})
			} else {
				issued, err = client.Renew(attempt, &pb.Renewal{RequestId: p.ID, CsrDer: p.CSR})
			}
			cancel()
			conn.Close()
			if err == nil {
				return s.install(issued)
			}
			// Remote error details may contain sensitive input.
			last = fmt.Errorf("certificate RPC failed (%s)", status.Code(err))
		}
	}
	return last
}

func (s *store) install(reply *pb.Certificate) error {
	if reply == nil || len(reply.MachineId) != 16 || len(reply.CertificateChainDer) != 1 ||
		(len(s.MachineID) > 0 && !bytes.Equal(reply.MachineId, s.MachineID)) ||
		reply.RenewAfterUnix <= time.Now().Unix() {
		return errors.New("invalid certificate reply")
	}
	next := s.state
	var err error
	next.Endpoints, err = endpoints(reply.Endpoints, s.Endpoints)
	if err != nil {
		return err
	}
	next.Leaf = reply.CertificateChainDer[0]
	next.Seed = s.Pending.Seed
	next.MachineID = reply.MachineId
	next.RenewAfter = reply.RenewAfterUnix
	next.Pending = nil
	roots, err := next.roots()
	if err != nil {
		return err
	}
	if _, err = next.identity(roots); err != nil {
		return err
	}
	s.state = next
	return s.save()
}
