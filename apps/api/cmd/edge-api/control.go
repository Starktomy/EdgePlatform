package main

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"io"
	"time"

	"edge.local/platform/apps/api/internal/cdnlogs"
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
	cdnlogs  *cdnlogs.Service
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
		}
		cancel()
		if authErr != nil {
			return authErr
		}
		if err != nil {
			return status.Error(codes.Unavailable, "usage storage unavailable")
		}
		if err = stream.Send(ack); err != nil {
			return err
		}
	}
}

func (s *controlAPI) ReportCDNAccess(stream pb.MachineControl_ReportCDNAccessServer) error {
	if s.cdnlogs == nil {
		return status.Error(codes.FailedPrecondition, "CDN access storage unavailable")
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
			return status.Error(codes.InvalidArgument, "too many CDN access batches")
		}
		ctx, cancel := context.WithTimeout(stream.Context(), 8*time.Second)
		id, authErr := s.auth.Authenticate(ctx, cert)
		var ack *pb.CDNAccessAck
		if authErr == nil {
			ack, err = s.cdnlogs.Ingest(ctx, id, batch)
		}
		cancel()
		if authErr != nil {
			return authErr
		}
		if err != nil {
			return status.Error(codes.Unavailable, "CDN access storage unavailable")
		}
		if err = stream.Send(ack); err != nil {
			return err
		}
	}
}

// Preserve admission decisions and hide internal SQL and driver errors.
func leaseRPCError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	return status.Error(codes.Unavailable, "proxy admission storage unavailable")
}

func (s *controlAPI) SyncSecurity(ctx context.Context, in *pb.SecurityReport) (*pb.SecuritySnapshot, error) {
	cert, err := verifiedPeer(ctx)
	if err != nil {
		return nil, err
	}
	call, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	machine, err := s.auth.Authenticate(call, cert)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(cert.Raw)
	reply, err := s.streams.SyncSecurity(call, machine, digest[:], in)
	if err != nil {
		if _, ok := status.FromError(err); !ok {
			return nil, status.Error(codes.Unavailable, "security synchronization unavailable")
		}
	}
	return reply, err
}

func (s *controlAPI) AcquireConnectionLease(ctx context.Context, in *pb.ConnectionLeaseRequest) (*pb.ConnectionLease, error) {
	cert, err := verifiedPeer(ctx)
	if err != nil {
		return nil, err
	}
	call, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	machine, err := s.auth.Authenticate(call, cert)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(cert.Raw)
	reply, err := s.streams.AcquireConnectionLease(call, machine, digest[:], in)
	return reply, leaseRPCError(err)
}

func (s *controlAPI) RenewConnectionLease(ctx context.Context, in *pb.ConnectionLeaseRenewal) (*pb.ConnectionLease, error) {
	cert, err := verifiedPeer(ctx)
	if err != nil {
		return nil, err
	}
	call, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	machine, err := s.auth.Authenticate(call, cert)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(cert.Raw)
	reply, err := s.streams.RenewConnectionLease(call, machine, digest[:], in)
	return reply, leaseRPCError(err)
}

func (s *controlAPI) ReleaseConnectionLease(ctx context.Context, in *pb.ConnectionLeaseRelease) (*pb.ConnectionLeaseAck, error) {
	cert, err := verifiedPeer(ctx)
	if err != nil {
		return nil, err
	}
	call, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	machine, err := s.auth.Authenticate(call, cert)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(cert.Raw)
	reply, err := s.streams.ReleaseConnectionLease(call, machine, digest[:], in)
	return reply, leaseRPCError(err)
}

// ReportTelemetry attributes each sample to the authenticated machine.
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

func newControlServer(db *sql.DB, authority tls.Certificate, roots *x509.CertPool, serving tls.Certificate, owner []byte, endpoints []string, secret []byte, managed *managedControl) (*grpc.Server, error) {
	ca, err := x509.ParseCertificate(authority.Certificate[0])
	if err != nil {
		return nil, err
	}
	signer, ok := authority.PrivateKey.(crypto.Signer)
	if !ok || !ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 ||
		time.Now().Before(ca.NotBefore) || !time.Now().Before(ca.NotAfter) {
		return nil, errors.New("invalid device certificate authority")
	}
	if roots == nil {
		roots = x509.NewCertPool()
	}
	roots.AddCert(ca)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serving},
		ClientCAs: roots, ClientAuth: tls.VerifyClientCertIfGiven}
	addresses := func() []string { return endpoints }
	if managed != nil {
		addresses = managed.endpoints
		cfg.Certificates = nil
		cfg.GetCertificate = managed.certificate
		cfg.SessionTicketsDisabled = true
	}
	rpc := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg)), grpc.WaitForHandlers(true), grpc.MaxRecvMsgSize(5<<20), grpc.MaxSendMsgSize(256<<10),
		grpc.MaxConcurrentStreams(64), grpc.ConnectionTimeout(5*time.Second))
	api := &controlAPI{
		auth:     machineauth.NewWithEndpointSource(db, ca, roots, signer, addresses),
		streams:  machinestream.NewWithEndpointSource(db, owner, addresses, 2*time.Second, 8*time.Second, secret),
		metering: metering.New(db),
		cdnlogs:  cdnlogs.New(db),
	}
	pb.RegisterMachineControlServer(rpc, api)

	return rpc, nil
}
