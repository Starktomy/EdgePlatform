// Package singbox contains the bounded sing-box data plane used by edge-proxy.
// It deliberately registers only the protocols implemented by this worker.
package singbox

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/policy"
)

const (
	MaxInbounds = 64
	MaxUsers    = 4096
	maxCertFile = 1 << 20
)

var (
	ErrInvalid = errors.New("invalid sing-box snapshot")
	loopback   = [4]byte{127, 0, 0, 1}
)

// Handles reports whether a plan belongs to this worker. A mixed plan is
// intentionally rejected by ParseConfig instead of silently dropping either
// handler.
func Handles(plan *artifact.ProxyPlan) bool {
	if plan == nil || len(plan.Inbounds) == 0 {
		return false
	}
	for _, in := range plan.Inbounds {
		if in != nil {
			if _, ok := ProtocolHandlerFor(in.Protocol); ok {
				return true
			}
		}
	}
	return false
}

type Inbound struct {
	EndpointID [16]byte
	Tag        string
	RealmID    [16]byte
	Port       uint16
	Protocol   string
	Transport  string
	Security   string
	Flow       string
	CertPath   string
	KeyPath    string
	Options    InboundOptions
}

type InboundOptions struct {
	Method                   string
	ServerPassword           string
	AlterID                  uint32
	WSPath                   string
	GRPCService              string
	HTTPPath                 string
	HTTPHost                 []string
	RealityPrivateKey        string
	RealityShortID           []string
	Obfs                     string
	ObfsPassword             string
	UpMbps                   uint32
	DownMbps                 uint32
	CongestionControl        string
	ALPN                     []string
	PaddingScheme            string
	MieruTransport           string
	TrafficPattern           string
	RealityHandshake         string
	RealityHandshakePort     uint32
	RealityServerName        string
	ECHKey                   string
	KernelTx                 bool
	KernelRx                 bool
	MasqueradeType           string
	MasqueradeDirectory      string
	MasqueradeURL            string
	MasqueradeStatus         uint32
	MasqueradeContentType    string
	MasqueradeContent        string
	MultiplexEnabled         bool
	MultiplexPadding         bool
	BrutalEnabled            bool
	BrutalUpMbps             uint32
	BrutalDownMbps           uint32
	ShadowTLSHandshakeServer string
	ZeroRTTHandshake         bool
	RealityMaxTimeDifference string
}

func (o InboundOptions) masquerade() policy.Masquerade {
	return policy.Masquerade{
		Type: o.MasqueradeType, Directory: o.MasqueradeDirectory, URL: o.MasqueradeURL,
		Status: o.MasqueradeStatus, ContentType: o.MasqueradeContentType, Content: o.MasqueradeContent,
	}
}

func inboundOptionsFromProto(raw *artifact.SingBoxOptions) InboundOptions {
	if raw == nil {
		return InboundOptions{}
	}
	return InboundOptions{
		Method: raw.Method, ServerPassword: raw.ServerPassword, AlterID: raw.AlterId,
		WSPath: raw.WsPath, GRPCService: raw.GrpcService, HTTPPath: raw.HttpPath,
		HTTPHost: append([]string(nil), raw.HttpHost...), RealityPrivateKey: raw.RealityPrivateKey,
		RealityShortID: append([]string(nil), raw.RealityShortId...), Obfs: raw.Obfs,
		ObfsPassword: raw.ObfsPassword, UpMbps: raw.UpMbps, DownMbps: raw.DownMbps,
		CongestionControl: raw.CongestionControl, ALPN: append([]string(nil), raw.Alpn...),
		PaddingScheme: raw.PaddingScheme, MieruTransport: raw.MieruTransport,
		TrafficPattern: raw.TrafficPattern, RealityHandshake: raw.RealityHandshakeServer,
		RealityHandshakePort: raw.RealityHandshakePort, RealityServerName: raw.RealityServerName,
		ECHKey: raw.EchKey, KernelTx: raw.KernelTx, KernelRx: raw.KernelRx,
		MasqueradeType: raw.MasqueradeType, MasqueradeDirectory: raw.MasqueradeDirectory, MasqueradeURL: raw.MasqueradeUrl,
		MasqueradeStatus: raw.MasqueradeStatus, MasqueradeContentType: raw.MasqueradeContentType,
		MasqueradeContent: raw.MasqueradeContent, MultiplexEnabled: raw.MultiplexEnabled,
		MultiplexPadding: raw.MultiplexPadding, BrutalEnabled: raw.BrutalEnabled,
		BrutalUpMbps: raw.BrutalUpMbps, BrutalDownMbps: raw.BrutalDownMbps,
		ShadowTLSHandshakeServer: raw.ShadowtlsHandshakeServer, ZeroRTTHandshake: raw.ZeroRttHandshake,
		RealityMaxTimeDifference: raw.RealityMaxTimeDifference,
	}
}

type User struct {
	Key                 string
	Grant               [16]byte
	PolicyID            [16]byte
	Policy              limits.Policy
	Principal           [16]byte
	Credential          [16]byte
	Entitlement         [16]byte
	Generation          uint64
	EntitlementRevision uint64
	Protocol            string
	Material            []byte
	Endpoints           map[string]struct{}
	From                time.Time
	Until               time.Time
}

type Quota struct {
	ID           [16]byte
	Entitlement  [16]byte
	Principal    [16]byte
	Units        uint64
	ValidUntilMs int64
}

type Config struct {
	// A checkpoint with unavailable local TLS material may restore identity
	// fences and quotas, but must never be used to start a listener.
	missingTLS   bool
	Inbounds     []Inbound
	Users        []User
	Quotas       []Quota
	Revoked      map[string]uint64
	EgressRef    [16]byte
	EgressBind   netip.Addr // legacy IPv4 or single-family binding
	EgressBind6  netip.Addr
	PublicEgress bool
	QuotaFloors  map[[16]byte]uint64
	GrantLimits  map[[16]byte]*limits.Quota
	Connections  *limits.Table
	SourceDenied func(netip.Addr) bool `json:"-"`
	Until        time.Time
}

func (c *Config) ActiveUsers(now time.Time) []User {
	out := make([]User, 0, len(c.Users))
	for _, user := range c.Users {
		if !now.Before(user.From) && now.Before(user.Until) && now.Before(c.Until) {
			out = append(out, user)
		}
	}
	return out
}

func (c *Config) nextTransition(now time.Time) time.Time {
	next := c.Until
	for _, user := range c.Users {
		if user.From.After(now) && user.From.Before(next) {
			next = user.From
		}
		if user.Until.After(now) && user.Until.Before(next) {
			next = user.Until
		}
	}
	return next
}

func ParseConfig(plan *artifact.ProxyPlan, machine []byte, revision uint64, manifestExpiresAt int64,
	instructionExpires time.Time, stateDir string, target netip.AddrPort, now time.Time) (*Config, error) {
	return parseConfig(plan, machine, revision, manifestExpiresAt, instructionExpires, stateDir, target, now, false)
}

// ParseCheckpoint tolerates only missing or expired runtime credentials. All
// structural, authorization, revocation and identity checks still apply.
func ParseCheckpoint(plan *artifact.ProxyPlan, machine []byte, revision uint64, manifestExpiresAt int64,
	instructionExpires time.Time, stateDir string, target netip.AddrPort, now time.Time) (*Config, error) {
	return parseConfig(plan, machine, revision, manifestExpiresAt, instructionExpires, stateDir, target, now, true)
}

func (c *Config) MissingTLS() bool { return c.missingTLS }

func parseConfig(plan *artifact.ProxyPlan, machine []byte, revision uint64, manifestExpiresAt int64,
	instructionExpires time.Time, stateDir string, target netip.AddrPort, now time.Time, restoring bool) (*Config, error) {
	if plan == nil || len(machine) != 16 || revision == 0 || manifestExpiresAt <= 0 || stateDir == "" ||
		!target.IsValid() || target.Addr() != netip.MustParseAddr("127.0.0.1") || target.Port() == 0 {
		return nil, ErrInvalid
	}
	if len(plan.Inbounds) == 0 || len(plan.Inbounds) > MaxInbounds ||
		len(plan.EgressPolicyRef) != 0 && len(plan.EgressPolicyRef) != 16 {
		return nil, ErrInvalid
	}
	bundle := plan.Access
	if bundle == nil || !bundle.FullSnapshot || bundle.Revision != revision || bundle.BaseRevision != 0 ||
		!bytes.Equal(bundle.AssignmentId, machine) || bundle.ExpiresAtMs <= 0 ||
		len(bundle.Upsert) > MaxUsers || len(bundle.Grants) > MaxUsers {
		return nil, ErrInvalid
	}
	until := time.UnixMilli(min(manifestExpiresAt, bundle.ExpiresAtMs))
	if instructionExpires.Unix() < until.Unix() {
		until = time.Unix(instructionExpires.Unix(), 0)
	}
	cfg := &Config{Revoked: revocations(bundle.Revoke), Until: until}
	if len(plan.EgressPolicyRef) == 16 {
		copy(cfg.EgressRef[:], plan.EgressPolicyRef)
		if cfg.EgressRef == ([16]byte{}) {
			return nil, ErrInvalid
		}
	}
	if len(bundle.Revoke) > MaxUsers {
		return nil, ErrInvalid
	}
	for _, r := range bundle.Revoke {
		if r == nil || len(r.CredentialId) != 16 || r.DenyThroughGeneration == 0 {
			return nil, ErrInvalid
		}
	}

	state, err := os.OpenRoot(stateDir)
	if err != nil {
		return nil, ErrInvalid
	}
	defer state.Close()
	realm := [16]byte{}
	seenEndpoint := make(map[string]struct{})
	endpointProtocol := make(map[string]string)
	seenPort := make(map[uint16]struct{})
	for _, in := range plan.Inbounds {
		if in == nil || len(in.EndpointId) != 16 || len(in.RealmId) != 16 {
			return nil, ErrInvalid
		}
		handler, ok := ProtocolHandlerFor(in.Protocol)
		if !ok || handler.ValidateInbound(in) != nil {
			return nil, ErrInvalid
		}
		l := in.Listener
		if l == nil || !listenerTransportSupported(handler, l.Transport) || l.Ipv6Only || len(l.Address) != 4 ||
			!bytes.Equal(l.Address, loopback[:]) || l.Port == 0 || l.Port > 65535 ||
			netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", l.Port)) == target {
			return nil, ErrInvalid
		}
		var ep [16]byte
		copy(ep[:], in.EndpointId)
		var r [16]byte
		copy(r[:], in.RealmId)
		if len(seenEndpoint) == 0 {
			realm = r
		} else if realm != r {
			return nil, ErrInvalid
		}
		if _, exists := seenEndpoint[string(ep[:])]; exists {
			return nil, ErrInvalid
		}
		if _, exists := seenPort[uint16(l.Port)]; exists {
			return nil, ErrInvalid
		}
		seenEndpoint[string(ep[:])] = struct{}{}
		endpointProtocol[string(ep[:])] = in.Protocol
		seenPort[uint16(l.Port)] = struct{}{}
		entry := Inbound{
			EndpointID: ep, Tag: "singbox-" + hex.EncodeToString(ep[:]), RealmID: r,
			Port: uint16(l.Port), Protocol: in.Protocol, Transport: in.LinkTransport,
			Security: in.SecurityMode, Flow: in.FlowKey,
		}
		entry.Options = inboundOptionsFromProto(in.GetSingbox())
		if in.SecurityMode == "tls" {
			if len(in.SealedCertificateRef) != sha256.Size {
				return nil, ErrInvalid
			}
			entry.CertPath, entry.KeyPath, err = readCertificate(state, stateDir, in.SealedCertificateRef, now)
			if err != nil {
				if !restoring {
					return nil, ErrInvalid
				}
				cfg.missingTLS = true
			}
		} else if len(in.SealedCertificateRef) != 0 {
			return nil, ErrInvalid
		}
		cfg.Inbounds = append(cfg.Inbounds, entry)
	}
	if len(cfg.Inbounds) == 0 {
		return nil, ErrInvalid
	}
	grants := make(map[string]*access.Grant, len(bundle.Grants))
	seenIDs := make(map[string]bool)
	for _, grant := range bundle.Grants {
		if grant == nil || len(grant.Id) != 16 || len(grant.EntitlementId) != 16 ||
			len(grant.PeriodId) != 16 || grant.ReservedUnits == 0 ||
			grant.ValidUntilMs <= 0 || grant.PolicyRevision == 0 ||
			len(grant.PrincipalId) != 0 && len(grant.PrincipalId) != 16 {
			return nil, ErrInvalid
		}
		key := string(grant.EntitlementId) + string(grant.PrincipalId)
		if seenIDs[string(grant.Id)] || grants[key] != nil || bytes.Equal(grant.Id, make([]byte, 16)) {
			return nil, ErrInvalid
		}
		seenIDs[string(grant.Id)] = true
		grants[key] = grant
		item := Quota{Units: grant.ReservedUnits, ValidUntilMs: grant.ValidUntilMs}
		copy(item.ID[:], grant.Id)
		copy(item.Entitlement[:], grant.EntitlementId)
		copy(item.Principal[:], grant.PrincipalId)
		cfg.Quotas = append(cfg.Quotas, item)
	}
	seenBinding := make(map[string]struct{})
	seenCredential := make(map[string]struct{})
	seenLogin := make(map[string]struct{})
	for _, b := range bundle.Upsert {
		if b == nil || len(b.PrincipalId) != 16 || len(b.CredentialId) != 16 || len(b.EntitlementId) != 16 ||
			len(b.RealmId) != 16 || !bytes.Equal(b.RealmId, realm[:]) || b.Generation == 0 ||
			b.ValidUntilMs <= b.ValidFromMs || len(b.EndpointIds) == 0 ||
			len(b.AccessPolicyId) != 0 && len(b.AccessPolicyId) != 16 {
			return nil, ErrInvalid
		}
		identity := b.GetProtocol()
		if identity == nil {
			return nil, ErrInvalid
		}
		grant := grants[string(b.EntitlementId)+string(b.PrincipalId)]
		if grant == nil {
			grant = grants[string(b.EntitlementId)]
		}
		if grant == nil || grant.ValidUntilMs <= b.ValidFromMs {
			continue
		}
		quotaGrantID := [16]byte(grant.Id)
		handler, ok := ProtocolHandlerFor(identity.Protocol)
		if !ok {
			return nil, ErrInvalid
		}
		bindingKey := identity.Protocol + "|" + hex.EncodeToString(b.PrincipalId)
		if _, exists := seenBinding[bindingKey]; exists {
			return nil, ErrInvalid
		}
		credentialKey := identity.Protocol + "|" + hex.EncodeToString(b.CredentialId)
		if _, exists := seenCredential[credentialKey]; exists {
			return nil, ErrInvalid
		}
		if b.Generation <= cfg.Revoked[hex.EncodeToString(b.CredentialId)] {
			return nil, ErrInvalid
		}
		seenBinding[bindingKey] = struct{}{}
		seenCredential[credentialKey] = struct{}{}
		endpoints := make(map[string]struct{}, len(b.EndpointIds))
		for _, raw := range b.EndpointIds {
			if len(raw) != 16 {
				return nil, ErrInvalid
			}
			if _, ok := seenEndpoint[string(raw)]; !ok {
				return nil, ErrInvalid
			}
			if endpointProtocol[string(raw)] != identity.Protocol {
				return nil, ErrInvalid
			}
			epHex := hex.EncodeToString(raw)
			if _, duplicate := endpoints[epHex]; duplicate {
				return nil, ErrInvalid
			}
			endpoints[epHex] = struct{}{}
		}
		var principal, credential, entitlement, policyID [16]byte
		copy(principal[:], b.PrincipalId)
		copy(credential[:], b.CredentialId)
		copy(entitlement[:], b.EntitlementId)
		copy(policyID[:], b.AccessPolicyId)
		var material []byte
		validated := false
		for _, entry := range cfg.Inbounds {
			if entry.Protocol != identity.Protocol {
				continue
			}
			if _, ok := endpoints[strings.TrimPrefix(entry.Tag, "singbox-")]; !ok {
				continue
			}
			m, err := handler.ValidateMaterial(entry, identity.SealedMaterial)
			if err != nil {
				return nil, ErrInvalid
			}
			material = m
			validated = true
			if lh, ok := handler.(protocolLoginHandler); ok {
				if login := lh.Login(entry, material); login != "" {
					loginKey := entry.Tag + "|" + login
					if _, exists := seenLogin[loginKey]; exists {
						return nil, ErrInvalid
					}
					seenLogin[loginKey] = struct{}{}
				}
			}
		}
		if !validated {
			return nil, ErrInvalid
		}
		cfg.Users = append(cfg.Users, User{
			Key:   identity.Protocol + ":" + hex.EncodeToString(principal[:]) + ":" + strconv.FormatUint(b.Generation, 10),
			Grant: quotaGrantID, PolicyID: policyID,
			Principal: principal, Credential: credential, Entitlement: entitlement, Generation: b.Generation,
			EntitlementRevision: b.EntitlementRevision,
			Protocol:            identity.Protocol, Material: material, Endpoints: endpoints,
			From: time.UnixMilli(b.ValidFromMs), Until: time.UnixMilli(min(b.ValidUntilMs, grant.ValidUntilMs)),
		})
	}
	return cfg, nil
}

func revocations(entries []*access.Revocation) map[string]uint64 {
	out := make(map[string]uint64)
	for _, entry := range entries {
		if entry == nil || len(entry.CredentialId) != 16 {
			continue
		}
		key := hex.EncodeToString(entry.CredentialId)
		if entry.DenyThroughGeneration > out[key] {
			out[key] = entry.DenyThroughGeneration
		}
	}
	return out
}

func canonicalUUID(raw []byte) (string, bool) {
	if len(raw) != 36 {
		return "", false
	}
	for i, b := range raw {
		switch i {
		case 8, 13, 18, 23:
			if b != '-' {
				return "", false
			}
		default:
			if !(b >= '0' && b <= '9') && !(b >= 'a' && b <= 'f') && !(b >= 'A' && b <= 'F') {
				return "", false
			}
		}
	}
	return strings.ToLower(string(raw)), true
}

func readCertificate(root *os.Root, stateDir string, fingerprint []byte, now time.Time) (string, string, error) {
	certs, err := root.Lstat("certs")
	if err != nil || !certs.IsDir() || certs.Mode().Perm() != 0700 || certs.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return "", "", ErrInvalid
	}
	dir, err := root.OpenRoot("certs")
	if err != nil {
		return "", "", ErrInvalid
	}
	defer dir.Close()
	name := hex.EncodeToString(fingerprint)
	certPEM, err := readPrivateCertificate(dir, name+".crt")
	if err != nil {
		return "", "", ErrInvalid
	}
	keyPEM, err := readPrivateCertificate(dir, name+".key")
	if err != nil {
		return "", "", ErrInvalid
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return "", "", ErrInvalid
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.NotBefore.After(now) || !leaf.NotAfter.After(now) {
		return "", "", ErrInvalid
	}
	digest := sha256.Sum256(leaf.Raw)
	if !bytes.Equal(digest[:], fingerprint) {
		return "", "", ErrInvalid
	}
	absolute, err := filepath.Abs(stateDir)
	if err != nil {
		return "", "", ErrInvalid
	}
	return filepath.Join(absolute, "certs", name+".crt"), filepath.Join(absolute, "certs", name+".key"), nil
}

func readPrivateCertificate(root *os.Root, name string) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) ||
		info.Size() <= 0 || info.Size() > maxCertFile {
		return nil, ErrInvalid
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, ErrInvalid
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() > maxCertFile {
		return nil, ErrInvalid
	}
	out, err := io.ReadAll(io.LimitReader(file, maxCertFile+1))
	if err != nil || len(out) > maxCertFile {
		return nil, ErrInvalid
	}
	return out, nil
}

func SpecHash(cfg *Config, target netip.AddrPort) [32]byte {
	return specHashAt(cfg, target, time.Now())
}

// Only credentials installed in immutable listeners require a rebuild. Hash
// exactly the same overlapping windows as compile, including future users.
func specHashAt(cfg *Config, target netip.AddrPort, now time.Time) [32]byte {
	h := sha256.New()
	h.Write([]byte("edge-singbox-v1\n"))
	h.Write(target.Addr().AsSlice())
	h.Write([]byte{byte(target.Port() >> 8), byte(target.Port())})
	for _, bind := range []netip.Addr{cfg.EgressBind, cfg.EgressBind6} {
		if bind.IsValid() {
			h.Write([]byte{1})
			h.Write(bind.AsSlice())
		} else {
			h.Write([]byte{0})
		}
	}
	if cfg.PublicEgress {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	for _, in := range cfg.Inbounds {
		h.Write([]byte(in.Tag))
		h.Write([]byte{0, byte(in.Port >> 8), byte(in.Port)})
		h.Write(in.RealmID[:])
		h.Write([]byte(in.Protocol))
		h.Write([]byte(in.Transport))
		h.Write([]byte(in.Security))
		h.Write([]byte(in.Flow))
		h.Write([]byte(in.CertPath))
		h.Write([]byte(in.KeyPath))
		options, _ := json.Marshal(in.Options)
		h.Write(options)
	}
	for _, user := range cfg.Users {
		handler, ok := ProtocolHandlerFor(user.Protocol)
		if ok && handler.UpdatesSupported() || !user.overlaps(cfg, now) {
			continue
		}
		h.Write([]byte(user.Key))
		h.Write(user.PolicyID[:])
		h.Write([]byte{byte(user.Generation >> 56), byte(user.Generation >> 48), byte(user.Generation >> 40), byte(user.Generation >> 32), byte(user.Generation >> 24), byte(user.Generation >> 16), byte(user.Generation >> 8), byte(user.Generation)})
		h.Write([]byte(user.Protocol))
		h.Write(user.Material)
		endpoints := make([]string, 0, len(user.Endpoints))
		for endpoint := range user.Endpoints {
			endpoints = append(endpoints, endpoint)
		}
		sort.Strings(endpoints)
		for _, endpoint := range endpoints {
			h.Write([]byte(endpoint))
			h.Write([]byte{0})
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (u User) overlaps(cfg *Config, now time.Time) bool {
	return u.Until.After(now) && u.From.Before(cfg.Until)
}
