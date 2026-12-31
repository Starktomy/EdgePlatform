package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"edge.local/platform/contracts/device"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"edge.local/platform/contracts/policy"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	maxManifest       = 4 << 20
	maxEnvelope       = maxManifest + 64<<10
	proxyCapability   = "proxy_forward_v1"
	singboxCapability = "singbox_v1"
)

var (
	errArtifact   = errors.New("invalid worker artifact")
	errWorker     = errors.New("worker unavailable")
	errWorkerPath = errors.New("unsafe worker path")
)

// The worker socket and artifact store are never supplied by the controller.
func privatePath(path string, mode os.FileMode) error {
	st, err := os.Lstat(path)
	if err != nil || st.Mode() != mode || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errWorkerPath
	}
	return nil
}

func prepareWorker(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return errWorkerPath
	}
	if err := privatePath(dir, os.ModeDir|0700); err != nil {
		return err
	}
	for _, name := range []string{"artifacts", "certs"} {
		sub := filepath.Join(dir, name)
		if err := os.Mkdir(sub, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return errWorkerPath
		}
		if err := privatePath(sub, os.ModeDir|0700); err != nil {
			return err
		}
	}
	return nil
}

type certificatePackage struct {
	Fingerprint string `json:"fingerprint"`
	ChainPEM    []byte `json:"chain_pem"`
	PrivatePEM  []byte `json:"private_key_pem"`
}

func installCDNCertificates(job workerJob, plain []byte) error {
	var manifest artifact.Manifest
	if proto.Unmarshal(plain, &manifest) != nil || manifest.GetCdn() == nil {
		return errArtifact
	}
	for _, site := range manifest.GetCdn().Sites {
		if len(site.SealedCertificateRef) == 0 {
			continue
		}
		packageRaw, err := device.OpenProxy(site.SealedCertificateRef, ed25519.NewKeyFromSeed(job.seed), job.machine)
		if err != nil {
			return errArtifact
		}
		var material certificatePackage
		if len(packageRaw) > 512<<10 || json.Unmarshal(packageRaw, &material) != nil ||
			len(material.ChainPEM) == 0 || len(material.ChainPEM) > 256<<10 ||
			len(material.PrivatePEM) == 0 || len(material.PrivatePEM) > 64<<10 ||
			len(material.Fingerprint) != sha256.Size*2 || material.Fingerprint != hex.EncodeToString(site.CertificateSha256) {
			return errArtifact
		}
		if _, err = device.CheckServerCertificate(material.ChainPEM, material.PrivatePEM, site.CertificateSha256, site.VerifiedHosts, time.Now()); err != nil {
			return errArtifact
		}
		if err = prepareWorker(job.dir); err != nil {
			return err
		}
		directory, err := os.OpenFile(filepath.Join(job.dir, "certs"), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return errWorkerPath
		}
		err = writeManagedPair(directory, material)
		_ = directory.Close()
		if err != nil {
			return errWorkerPath
		}
	}
	return nil
}

const certOwnerPrefix = ".edge-owned-"

func certOwner(chain, key []byte) []byte {
	a, b := sha256.Sum256(chain), sha256.Sum256(key)
	return append(a[:], b[:]...)
}

func matchesOwner(dir *os.File, fp string) bool {
	marker, _ := filterFileAt(dir, certOwnerPrefix+fp, 2*sha256.Size)
	if len(marker) != 2*sha256.Size {
		return false
	}
	chain, _ := filterFileAt(dir, fp+".crt", 256<<10)
	key, _ := filterFileAt(dir, fp+".key", 64<<10)
	return len(chain) > 0 && len(key) > 0 && bytes.Equal(marker, certOwner(chain, key))
}

func writeManagedPair(dir *os.File, m certificatePackage) error {
	fp := m.Fingerprint
	var st unix.Stat_t
	absent := func(name string) bool {
		return errors.Is(unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT)
	}
	noCert, noKey := absent(fp+".crt"), absent(fp+".key")
	owner := certOwner(m.ChainPEM, m.PrivatePEM)
	if noCert != noKey {
		// An interrupted install may be completed only if the surviving
		// file and the durable marker both match this exact delivery.
		marker, _ := filterFileAt(dir, certOwnerPrefix+fp, 2*sha256.Size)
		if !bytes.Equal(marker, owner) {
			return errWorkerPath
		}
		if noCert {
			key, _ := filterFileAt(dir, fp+".key", 64<<10)
			if !bytes.Equal(key, m.PrivatePEM) {
				return errWorkerPath
			}
			return atomicWrite(dir, fp+".crt", m.ChainPEM)
		}
		chain, _ := filterFileAt(dir, fp+".crt", 256<<10)
		if !bytes.Equal(chain, m.ChainPEM) {
			return errWorkerPath
		}
		return atomicWrite(dir, fp+".key", m.PrivatePEM)
	}
	if !noCert && !matchesOwner(dir, fp) {
		// The worker validates the local pair against the pinned fingerprint.
		return nil
	}
	if noCert && noKey {
		if err := atomicWrite(dir, certOwnerPrefix+fp, owner); err != nil {
			return err
		}
	}
	if err := atomicWrite(dir, fp+".crt", m.ChainPEM); err != nil {
		return err
	}
	if err := atomicWrite(dir, fp+".key", m.PrivatePEM); err != nil {
		return err
	}
	if !noCert || !noKey {
		return atomicWrite(dir, certOwnerPrefix+fp, owner)
	}
	return nil
}

// Only a verified, durable worker checkpoint supersedes the previous files.
// A failed or ambiguous Execute leaves both generations available for recovery.
func pruneVerified(job workerJob, plain []byte) {
	i := job.instruction
	keep := hex.EncodeToString(i.ArtifactSha256)
	prune := func(subdir string, visit func(*os.File, string)) {
		dir, err := os.OpenFile(filepath.Join(job.dir, subdir), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return
		}
		defer dir.Close()
		entries, err := dir.ReadDir(-1)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if entry.Type().IsRegular() {
				visit(dir, entry.Name())
			}
		}
		_ = dir.Sync()
	}
	digestName := func(name string) bool {
		if len(name) != 2*sha256.Size {
			return false
		}
		b, err := hex.DecodeString(name)
		return err == nil && name == hex.EncodeToString(b)
	}
	prune("artifacts", func(dir *os.File, name string) {
		if name != keep && digestName(name) {
			_ = unix.Unlinkat(int(dir.Fd()), name, 0)
		}
	})
	if i.Desired.Target.Module != pb.Module_CDN {
		return
	}
	var m artifact.Manifest
	if proto.Unmarshal(plain, &m) != nil || m.GetCdn() == nil {
		return
	}
	// Local references take precedence when multiple sites share a leaf.
	local := map[string]bool{}
	for _, site := range m.GetCdn().Sites {
		fp := hex.EncodeToString(site.CertificateSha256)
		local[fp] = local[fp] || len(site.SealedCertificateRef) == 0
	}
	prune("certs", func(dir *os.File, name string) {
		fp, ok := strings.CutPrefix(name, certOwnerPrefix)
		if !ok || !digestName(fp) {
			return
		}
		fd := int(dir.Fd())
		if preinstalled, live := local[fp]; live {
			if preinstalled {
				_ = unix.Unlinkat(fd, name, 0)
			}
			return
		}
		if !matchesOwner(dir, fp) {
			return
		}
		unlinkFile := func(name string) bool {
			err := unix.Unlinkat(fd, name, 0)
			return err == nil || errors.Is(err, os.ErrNotExist)
		}
		if unlinkFile(fp+".key") && unlinkFile(fp+".crt") {
			_ = unix.Unlinkat(fd, name, 0)
		}
	})
}

func storeArtifact(dir string, handle, data []byte) error {
	if len(handle) != sha256.Size {
		return errArtifact
	}
	if err := prepareWorker(dir); err != nil {
		return err
	}
	keep := hex.EncodeToString(handle)
	f, err := os.OpenFile(filepath.Join(dir, "artifacts"), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errWorkerPath
	}
	defer f.Close()
	return atomicWrite(f, keep, data)
}

// Authenticate every Unix connection before gRPC can write its HTTP/2 preface.
// Unix file ownership alone does not establish which process accepted the dial.
func dialWorker(ctx context.Context, path string) (net.Conn, error) {
	if privatePath(path, os.ModeSocket|0600) != nil {
		return nil, errWorkerPath
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	raw, err := conn.(*net.UnixConn).SyscallConn()
	var peer *syscall.Ucred
	var sockErr error
	if err == nil {
		err = raw.Control(func(fd uintptr) {
			peer, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		})
	}
	if err != nil || sockErr != nil || peer == nil || int(peer.Uid) != os.Geteuid() {
		conn.Close()
		return nil, errWorkerPath
	}
	return conn, nil
}

func executeWorker(ctx context.Context, dir string, i *pb.Instruction, epoch uint64) (*pb.Result, error) {
	socket := filepath.Join(dir, "worker.sock")
	conn, err := grpc.NewClient("passthrough:///edge-worker",
		grpc.WithContextDialer(func(c context.Context, _ string) (net.Conn, error) { return dialWorker(c, socket) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry(),
		grpc.WithDisableServiceConfig(), grpc.WithNoProxy())
	if err != nil {
		return nil, errWorker
	}
	defer conn.Close()
	req := &local.ExecuteRequest{Instruction: i, SessionEpoch: epoch, SchemaVersion: 1, LocalHandle: i.ArtifactSha256}
	client := local.NewWorkloadClient(conn)
	// A lost Execute reply has an unknown outcome. Reconcile by operation ID
	// on this authenticated socket before retrying the immutable instruction.
	// Only this module waits. Its deadline cannot cancel other deployments.
	for failures := 0; ctx.Err() == nil; failures++ {
		if failures > 0 {
			wait(ctx, failures-1)
			probe, cancel := context.WithTimeout(ctx, workerProbeTimeout)
			state, err := client.Status(probe, &local.StatusRequest{Target: i.Desired.Target}, grpc.MaxCallRecvMsgSize(1<<20))
			cancel()
			if err != nil && status.Code(err) != codes.Unimplemented && status.Code(err) != codes.NotFound {
				continue
			}
			for _, saved := range state.GetRecoveryResults() {
				if validWorkerResult(saved, i, epoch) && proto.Size(saved) <= maxResult {
					return saved, nil
				}
			}
		}
		r, err := client.Execute(ctx, req, grpc.MaxCallRecvMsgSize(maxResult))
		if err == nil && validWorkerResult(r, i, epoch) {
			return r, nil
		}
		if failures == 0 && ctx.Err() == nil {
			log.Printf("worker %s execution outcome unknown, reconciling", i.GetDesired().GetTarget().GetModule())
		}
	}
	return nil, errWorker
}

func fetchWorker(ctx context.Context, client pb.MachineControlClient, session *pb.Session, i *pb.Instruction) ([]byte, error) {
	req := &pb.ArtifactRequest{ArtifactId: i.ArtifactId, Target: i.Desired.Target, Session: session}
	stream, err := client.Fetch(ctx, req, grpc.MaxCallRecvMsgSize((256<<10)+64))
	if err != nil {
		return nil, errDisconnected
	}
	var sealed []byte
	for {
		chunk, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errDisconnected
		}
		if chunk.Offset != uint64(len(sealed)) || len(chunk.Data) == 0 || len(chunk.Data) > 256<<10 || len(chunk.Data) > maxEnvelope-len(sealed) {
			return nil, errArtifact
		}
		sealed = append(sealed, chunk.Data...)
	}
	return sealed, nil
}

func validateManifest(data, machine []byte, i *pb.Instruction, now time.Time) (time.Time, error) {
	var m artifact.Manifest
	digest := sha256.Sum256(data)
	if len(data) == 0 || len(data) > maxManifest || !bytes.Equal(i.ArtifactSha256, digest[:]) || proto.Unmarshal(data, &m) != nil ||
		(m.SchemaVersion != 1 && !(m.SchemaVersion == policy.SingBox114Schema && i.Desired.Target.Module == pb.Module_PROXY)) || !bytes.Equal(m.MachineId, machine) || !proto.Equal(m.Desired, i.Desired) {
		return time.Time{}, errArtifact
	}
	if i.Desired.Target.Module == pb.Module_CDN {
		plan := m.GetCdn()
		if !policy.ValidCDNOrigins(plan) || m.ExpiresAtMs <= now.UnixMilli() || i.ExecuteBeforeUnix <= now.Unix() {
			return time.Time{}, errArtifact
		}
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
		content := sha256.Sum256(raw)
		if err != nil || !bytes.Equal(content[:], i.Desired.ContentSha256) {
			return time.Time{}, errArtifact
		}
		return time.UnixMilli(m.ExpiresAtMs), nil
	}
	if i.Desired.Target.Module == pb.Module_ROUTING {
		plan := m.GetRouting()
		if plan == nil || m.ExpiresAtMs <= now.UnixMilli() || i.ExecuteBeforeUnix <= now.Unix() || !proto.Equal(plan.Intent, i.Routing) {
			return time.Time{}, errArtifact
		}
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
		content := sha256.Sum256(raw)
		if err != nil || !bytes.Equal(content[:], i.Desired.ContentSha256) {
			return time.Time{}, errArtifact
		}
		return time.UnixMilli(m.ExpiresAtMs), nil
	}
	if i.Desired.Target.Module != pb.Module_PROXY || m.GetProxy() == nil {
		return time.Time{}, errArtifact
	}
	p := m.GetProxy()
	a := p.Access
	if a == nil || !a.FullSnapshot || a.BaseRevision != 0 || a.Revision != i.Desired.Revision || !bytes.Equal(a.AssignmentId, machine) {
		return time.Time{}, errArtifact
	}
	expiry := time.UnixMilli(min(m.ExpiresAtMs, a.ExpiresAtMs))
	if !expiry.After(now) || i.ExecuteBeforeUnix <= now.Unix() {
		return time.Time{}, errArtifact
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(p)
	content := sha256.Sum256(raw)
	if err != nil || !bytes.Equal(content[:], i.Desired.ContentSha256) {
		return time.Time{}, errArtifact
	}
	return expiry, nil
}

func applyWorker(ctx context.Context, client pb.MachineControlClient, job workerJob) (*pb.Result, error) {
	i := job.instruction
	until := time.Unix(i.ExecuteBeforeUnix, 0)
	if i.Desired.Target.Module == pb.Module_CDN {
		// Allow the worker its TLS probe and prefetch budgets plus local
		// persistence, always bounded by the earlier release deadline.
		if limit := time.Now().Add(55 * time.Second); limit.Before(until) {
			until = limit
		}
	}
	deadline, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	data, err := fetchWorker(deadline, client, job.session, i)
	for retries := 0; errors.Is(err, errDisconnected) && deadline.Err() == nil; retries++ {
		wait(deadline, retries)
		if deadline.Err() != nil {
			break
		}
		data, err = fetchWorker(deadline, client, job.session, i)
	}
	if err != nil {
		return nil, err
	}
	// Managed CDN key material is sealed to the machine inside the mTLS manifest.
	plain := data
	if i.Desired.Target.Module == pb.Module_PROXY || i.Desired.Target.Module == pb.Module_ROUTING {
		plain, err = device.OpenProxy(data, ed25519.NewKeyFromSeed(job.seed), job.machine)
		if err != nil {
			return nil, errArtifact
		}
	}
	expiry, err := validateManifest(plain, job.machine, i, time.Now())
	if err != nil {
		return nil, err
	}
	if deadline.Err() != nil {
		return nil, errDisconnected
	}
	if i.Desired.Target.Module == pb.Module_CDN {
		if err := installCDNCertificates(job, plain); err != nil {
			return nil, err
		}
	}
	artifactPath := filepath.Join(job.dir, "artifacts", hex.EncodeToString(i.ArtifactSha256))
	_, statErr := os.Lstat(artifactPath)
	hadArtifact := statErr == nil
	if err := storeArtifact(job.dir, i.ArtifactSha256, plain); err != nil {
		return nil, err
	}
	execute, stop := context.WithDeadline(deadline, expiry)
	defer stop()
	if execute.Err() != nil {
		return nil, errDisconnected
	}
	result, err := executeWorker(execute, job.dir, i, job.session.Epoch)
	if err == nil && result.State == pb.ResultState_VERIFIED {
		pruneVerified(job, plain)
	} else if !hadArtifact && err == nil && result.State == pb.ResultState_FAILED {
		if dir, openErr := os.OpenFile(filepath.Join(job.dir, "artifacts"), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0); openErr == nil {
			_ = unix.Unlinkat(int(dir.Fd()), hex.EncodeToString(i.ArtifactSha256), 0)
			_ = dir.Close()
		}
	}
	return result, err
}
