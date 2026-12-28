package main

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"edge.local/platform/apps/api/internal/machineauth"
	"edge.local/platform/apps/api/internal/machinestream"
	"edge.local/platform/apps/api/internal/metering"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type controlAPI struct {
	pb.UnimplementedMachineControlServer
	auth     *machineauth.Service
	streams  *machinestream.Service
	metering *metering.Service
}

// Only Enroll accepts server-authenticated TLS without a client certificate.
// Every other implemented operation verifies the client and current DB binding.
func (s *controlAPI) Enroll(ctx context.Context, in *pb.Enrollment) (*pb.Certificate, error) {
	call, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return s.auth.Enroll(call, in)
}

func verifiedPeer(ctx context.Context) (*x509.Certificate, error) {
	p, ok := peer.FromContext(ctx)
	if ok {
		info, tlsOK := p.AuthInfo.(credentials.TLSInfo)
		if tlsOK && len(info.State.VerifiedChains) > 0 && len(info.State.VerifiedChains[0]) > 0 {
			return info.State.VerifiedChains[0][0], nil
		}
	}
	return nil, status.Error(codes.Unauthenticated, "verified machine certificate required")
}

func (s *controlAPI) Renew(ctx context.Context, in *pb.Renewal) (*pb.Certificate, error) {
	cert, err := verifiedPeer(ctx)
	if err != nil {
		return nil, err
	}
	call, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return s.auth.Renew(call, cert, in)
}

func (s *controlAPI) Connect(stream pb.MachineControl_ConnectServer) error {
	cert, err := verifiedPeer(stream.Context())
	if err != nil {
		return err
	}
	call, cancel := context.WithTimeout(stream.Context(), 5*time.Second)
	id, err := s.auth.Authenticate(call, cert)
	cancel()
	if err != nil {
		return err
	}
	digest := sha256.Sum256(cert.Raw)
	return s.streams.Connect(id, digest[:], stream)
}

// ReportTelemetry authenticates every sample against the current machine
// credential. The stream has no machine identifier field, so a node cannot
// claim another machine's inventory by changing a message value.
// ReportUsage accepts a bounded bidirectional stream. Every batch is
// re-authenticated against the current machine credential, and the database
// acknowledgement is sent only after the immutable batch is committed.
func (s *controlAPI) ReportUsage(stream pb.MachineControl_ReportUsageServer) error {
	if s.metering == nil {
		return status.Error(codes.FailedPrecondition, "metering service unavailable")
	}
	cert, err := verifiedPeer(stream.Context())
	if err != nil {
		return err
	}
	var messages int
	for {
		batch, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		messages++
		if messages > 256 {
			return status.Error(codes.InvalidArgument, "too many usage batches")
		}
		ctx, cancel := context.WithTimeout(stream.Context(), 5*time.Second)
		id, authErr := s.auth.Authenticate(ctx, cert)
		var ack *pb.UsageAck
		if authErr == nil {
			ack, err = s.metering.Ingest(ctx, id, batch)
		} else {
			err = authErr
		}
		cancel()
		if err != nil {
			return status.Error(codes.Unavailable, "usage storage unavailable")
		}
		if err = stream.Send(ack); err != nil {
			return err
		}
	}
}

func (s *controlAPI) ReportTelemetry(stream pb.MachineControl_ReportTelemetryServer) error {
	cert, err := verifiedPeer(stream.Context())
	if err != nil {
		return err
	}
	digest := sha256.Sum256(cert.Raw)
	var last uint64
	messages := 0
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&pb.TelemetryAck{LastSeenSequence: last})
		}
		if err != nil {
			return err
		}
		messages++
		if messages > 64 {
			return status.Error(codes.InvalidArgument, "too many telemetry samples")
		}
		ctx, cancel := context.WithTimeout(stream.Context(), 5*time.Second)
		id, authErr := s.auth.Authenticate(ctx, cert)
		if authErr == nil {
			var seen uint64
			seen, err = s.streams.ReportTelemetry(ctx, id, digest[:], msg)
			if err == nil {
				last = max(last, seen)
			}
		} else {
			err = authErr
		}
		cancel()
		if err != nil {
			return err
		}
	}
}

func (s *controlAPI) Fetch(in *pb.ArtifactRequest, stream pb.MachineControl_FetchServer) error {
	cert, err := verifiedPeer(stream.Context())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(stream.Context(), 5*time.Second)
	defer cancel()
	id, err := s.auth.Authenticate(ctx, cert)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(cert.Raw)
	fetch := s.streams.ProxyArtifact
	if in.GetTarget().GetModule() == pb.Module_CDN {
		fetch = s.streams.CDNArtifact
	} else if in.GetTarget().GetModule() == pb.Module_ROUTING {
		fetch = s.streams.RoutingArtifact
	}
	raw, err := fetch(ctx, id, digest[:], in)
	if err != nil {
		return err
	}
	for off := 0; off < len(raw); off += 64 << 10 {
		end := min(len(raw), off+64<<10)
		if err := stream.Send(&pb.Chunk{Offset: uint64(off), Data: raw[off:end]}); err != nil {
			return err
		}
	}
	return nil
}

func controlEndpoints(ctx context.Context, dir string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var endpoints []string
	for _, index := range []string{"1", "2"} {
		for {
			raw, err := os.ReadFile(filepath.Join(dir, "control-"+index+".addr"))
			if err == nil && len(raw) > 0 {
				value := strings.TrimSpace(string(raw))
				addr, e := net.ResolveTCPAddr("tcp4", value)
				if e != nil || !addr.IP.IsLoopback() || addr.Port == 0 {
					return nil, errors.New("invalid development control address")
				}
				endpoints = append(endpoints, value)
				break
			}
			if err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(40 * time.Millisecond):
			}
		}
	}
	return endpoints, nil
}

// Each replica runs in its own process with its own listener and DB pool.
// Only the disposable demo shares a local CA file across replicas.
func runControl(ctx context.Context, db *sql.DB, dir, index string) error {
	if index != "1" && index != "2" {
		return errors.New("invalid development replica")
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "machine-ca.pem"), filepath.Join(dir, "machine-ca.key"))
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok || !ca.IsCA {
		return errors.New("invalid development authority")
	}
	serving, err := tls.LoadX509KeyPair(filepath.Join(dir, "control.pem"), filepath.Join(dir, "control.key"))
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serving},
		ClientCAs: roots, ClientAuth: tls.VerifyClientCertIfGiven}
	port := os.Getenv("EDGE_CONTROL_PORT_" + index)
	if port == "" {
		port = "0"
	}
	l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return err
	}
	defer l.Close()
	file := filepath.Join(dir, "control-"+index+".addr")
	if err = os.WriteFile(file+".tmp", []byte(l.Addr().String()), 0600); err != nil {
		return err
	}
	if err = os.Rename(file+".tmp", file); err != nil {
		return err
	}
	endpoints, err := controlEndpoints(ctx, dir)
	if err != nil {
		return err
	}
	owner := randomKey()[:16]
	secret, err := subscriptionSecret()
	if err != nil {
		return err
	}
	rpc := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg)), grpc.MaxRecvMsgSize(256<<10), grpc.MaxSendMsgSize(256<<10),
		grpc.MaxConcurrentStreams(64), grpc.ConnectionTimeout(5*time.Second))
	api := &controlAPI{
		auth:     machineauth.New(db, ca, signer, endpoints),
		streams:  machinestream.NewWithSecret(db, owner, endpoints, 2*time.Second, 8*time.Second, secret),
		metering: metering.New(db),
	}
	pb.RegisterMachineControlServer(rpc, api)
	done := make(chan error, 1)
	go func() { done <- rpc.Serve(l) }()
	log.Printf("Control %s %s owner %s", index, l.Addr(), hex.EncodeToString(owner))
	select {
	case <-ctx.Done():
		rpc.Stop()
		return nil
	case err := <-done:
		return fmt.Errorf("control listener stopped: %w", err)
	}
}
