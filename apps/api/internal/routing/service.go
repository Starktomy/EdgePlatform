// Package routing owns operator-only BGP intent and encrypted router releases.
// BIRD and kernel WireGuard execute this state; this package never opens a
// routing socket or rewrites a network interface.
package routing

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
)

var (
	ErrDisconnected   = errors.New("backbone transport graph is disconnected")
	ErrLinkedRollback = errors.New("linked rollback requires two new routing drafts")
	ErrInvalid        = errors.New("invalid routing request")
	ErrDenied         = errors.New("routing action denied")
	ErrConflict       = errors.New("routing configuration conflict")
	ErrNotFound       = errors.New("routing resource not found")
)

const (
	roleSuperadmin  = "superadmin"
	maxPlanPeers    = 64
	maxPeerPrefixes = 4096
)

type Service struct {
	db     *sql.DB
	secret []byte
}

func New(db *sql.DB, secret []byte) (*Service, error) {
	if db == nil || len(secret) < 32 {
		return nil, ErrInvalid
	}
	return &Service{db: db, secret: bytes.Clone(secret)}, nil
}

type PeerConfig struct {
	ID              string   `json:"id"`
	PeerASN         uint32   `json:"peer_asn"`
	LocalIP         string   `json:"local_ip"`
	PeerIP          string   `json:"peer_ip"`
	Multihop        uint32   `json:"multihop"`
	MaxPrefixes     uint32   `json:"max_prefixes"`
	Password        string   `json:"password,omitempty"`
	ImportPrefixes  []string `json:"import_prefixes"`
	ImportFullTable bool     `json:"import_full_table,omitempty"`
	ExportPrefixes  []string `json:"export_prefixes,omitempty"`
	BFD             bool     `json:"bfd"`
}

type Config struct {
	HostNetwork    bool          `json:"host_network,omitempty"`
	HostAddresses  []HostAddress `json:"host_addresses,omitempty"`
	Enabled        bool          `json:"enabled"`
	BGPEnabled     bool          `json:"bgp_enabled"`
	LocalASN       uint32        `json:"local_asn"`
	RouterID       string        `json:"router_id"`
	FIBMode        string        `json:"fib_mode"`
	ECMP           bool          `json:"ecmp"`
	ECMPMaxPaths   uint32        `json:"ecmp_max_paths,omitempty"`
	RPKIEnabled    bool          `json:"rpki_enabled"`
	RPKIServers    []string      `json:"rpki_servers,omitempty"`
	OriginPrefixes []string      `json:"origin_prefixes"`
	Peers          []PeerConfig  `json:"peers"`
}

type peerSummary struct {
	ID              string   `json:"id"`
	PeerASN         uint32   `json:"peer_asn"`
	LocalIP         string   `json:"local_ip"`
	PeerIP          string   `json:"peer_ip"`
	Multihop        uint32   `json:"multihop"`
	MaxPrefixes     uint32   `json:"max_prefixes"`
	PasswordSet     bool     `json:"password_set"`
	ImportPrefixes  []string `json:"import_prefixes"`
	ImportFullTable bool     `json:"import_full_table,omitempty"`
	ExportPrefixes  []string `json:"export_prefixes"`
	BFD             bool     `json:"bfd"`
}

type PlanSummary struct {
	HostNetwork    bool          `json:"host_network,omitempty"`
	HostAddresses  []HostAddress `json:"host_addresses,omitempty"`
	Enabled        bool          `json:"enabled"`
	BGPEnabled     bool          `json:"bgp_enabled"`
	LocalASN       uint32        `json:"local_asn"`
	RouterID       string        `json:"router_id"`
	FIBMode        string        `json:"fib_mode"`
	ECMP           bool          `json:"ecmp"`
	ECMPMaxPaths   uint32        `json:"ecmp_max_paths,omitempty"`
	RPKIEnabled    bool          `json:"rpki_enabled"`
	RPKIServers    []string      `json:"rpki_servers,omitempty"`
	OriginPrefixes []string      `json:"origin_prefixes"`
	Peers          []peerSummary `json:"peers"`
}

func normalizeConfig(input Config) (Config, PlanSummary, [32]byte, error) {
	var empty Config
	var emptySummary PlanSummary
	var zero [32]byte
	input.RouterID = strings.TrimSpace(input.RouterID)
	if input.HostNetwork && !input.BGPEnabled && input.RouterID == "" {
		// The legacy envelope requires a router ID even on BIRD-free machines.
		// This identifier is never assigned to an interface.
		input.RouterID = "192.0.2.1"
	}
	routerID, err := netip.ParseAddr(input.RouterID)
	if err != nil || !routerID.Is4() || routerID.IsUnspecified() || routerID.IsMulticast() {
		return empty, emptySummary, zero, ErrInvalid
	}
	input.RouterID = routerID.String()
	if input.LocalASN == 0 || input.LocalASN == 23456 ||
		input.FIBMode != "full" && input.FIBMode != "filtered" && input.FIBMode != "default" && input.FIBMode != "none" ||
		input.BGPEnabled && !input.Enabled {
		return empty, emptySummary, zero, ErrInvalid
	}
	if input.ECMP && !input.BGPEnabled || !input.ECMP && input.ECMPMaxPaths != 0 {
		return empty, emptySummary, zero, ErrInvalid
	}
	if input.ECMP {
		if input.ECMPMaxPaths == 0 {
			input.ECMPMaxPaths = 8
		}
		if input.ECMPMaxPaths < 2 || input.ECMPMaxPaths > 16 {
			return empty, emptySummary, zero, ErrInvalid
		}
	}
	if !input.RPKIEnabled && len(input.RPKIServers) != 0 || input.RPKIEnabled && !input.BGPEnabled {
		return empty, emptySummary, zero, ErrInvalid
	}
	if input.RPKIEnabled {
		if len(input.RPKIServers) == 0 || len(input.RPKIServers) > 4 {
			return empty, emptySummary, zero, ErrInvalid
		}
		servers := make([]string, 0, len(input.RPKIServers))
		seenServers := make(map[string]bool, len(input.RPKIServers))
		for _, raw := range input.RPKIServers {
			address, parseErr := netip.ParseAddrPort(strings.TrimSpace(raw))
			if parseErr != nil || !validPeerAddr(address.Addr()) || address.Port() == 0 ||
				address.String() != strings.TrimSpace(raw) {
				return empty, emptySummary, zero, ErrInvalid
			}
			if !seenServers[address.String()] {
				seenServers[address.String()] = true
				servers = append(servers, address.String())
			}
		}
		slices.Sort(servers)
		input.RPKIServers = servers
	}
	input.OriginPrefixes, err = normalizePrefixes(input.OriginPrefixes, 0, true)
	if err != nil || !input.Enabled && (len(input.OriginPrefixes) != 0 || len(input.Peers) != 0 || input.BGPEnabled) ||
		!input.BGPEnabled && len(input.Peers) != 0 || len(input.Peers) > maxPlanPeers {
		return empty, emptySummary, zero, ErrInvalid
	}
	summary := PlanSummary{HostNetwork: input.HostNetwork, HostAddresses: slices.Clone(input.HostAddresses), Enabled: input.Enabled, BGPEnabled: input.BGPEnabled, LocalASN: input.LocalASN,
		RouterID: input.RouterID, FIBMode: input.FIBMode, ECMP: input.ECMP, ECMPMaxPaths: input.ECMPMaxPaths,
		RPKIEnabled: input.RPKIEnabled, RPKIServers: append([]string{}, input.RPKIServers...),
		Peers: []peerSummary{}, OriginPrefixes: append([]string{}, input.OriginPrefixes...)}
	// A failed validation must not erase a caller's filters on retry.
	input.Peers = slices.Clone(input.Peers)
	seenIP := make(map[string]bool)
	for index := range input.Peers {
		peer := &input.Peers[index]
		// Ignore caller-provided peer IDs when computing request idempotency.
		// The approval digest includes the generated IDs in the final plan.
		peer.ID = ""
		if peer.PeerASN == 0 || peer.Multihop < 1 || peer.Multihop > 255 ||
			peer.MaxPrefixes == 0 || peer.MaxPrefixes > 10_000_000 {
			return empty, emptySummary, zero, ErrInvalid
		}
		local, localErr := netip.ParseAddr(strings.TrimSpace(peer.LocalIP))
		remote, remoteErr := netip.ParseAddr(strings.TrimSpace(peer.PeerIP))
		if localErr != nil || remoteErr != nil || !validPeerAddr(local) || !validPeerAddr(remote) ||
			local.Is4() != remote.Is4() || local == remote || seenIP[remote.String()] {
			return empty, emptySummary, zero, ErrInvalid
		}
		peer.LocalIP, peer.PeerIP = local.String(), remote.String()
		if seenIP[peer.PeerIP] {
			return empty, emptySummary, zero, ErrInvalid
		}
		seenIP[peer.PeerIP] = true
		if len(peer.Password) > 80 || strings.Contains(peer.Password, "\\") || !printableASCII(peer.Password) {
			return empty, emptySummary, zero, ErrInvalid
		}
		familyBits := 32
		if remote.Is6() {
			familyBits = 128
		}
		peer.ImportPrefixes, err = normalizePrefixes(peer.ImportPrefixes, familyBits, input.FIBMode != "default")
		if err != nil || len(peer.ImportPrefixes) > maxPeerPrefixes || peer.ImportFullTable && len(peer.ImportPrefixes) > 0 {
			return empty, emptySummary, zero, ErrInvalid
		}
		peer.ExportPrefixes, err = normalizePrefixes(peer.ExportPrefixes, familyBits, true)
		if err != nil || len(peer.ExportPrefixes) > maxPeerPrefixes {
			return empty, emptySummary, zero, ErrInvalid
		}
		// Authorization to originate a prefix does not grant export to every peer.
		for _, exported := range peer.ExportPrefixes {
			if !slices.Contains(input.OriginPrefixes, exported) {
				return empty, emptySummary, zero, ErrInvalid
			}
		}
		summary.Peers = append(summary.Peers, peerSummary{ID: peer.ID, PeerASN: peer.PeerASN,
			LocalIP: peer.LocalIP, PeerIP: peer.PeerIP, Multihop: peer.Multihop, MaxPrefixes: peer.MaxPrefixes,
			PasswordSet: peer.Password != "", ImportFullTable: peer.ImportFullTable, ImportPrefixes: append([]string{}, peer.ImportPrefixes...),
			ExportPrefixes: append([]string{}, peer.ExportPrefixes...), BFD: peer.BFD})
	}
	sort.Slice(input.Peers, func(i, j int) bool {
		if input.Peers[i].PeerIP == input.Peers[j].PeerIP {
			return input.Peers[i].PeerASN < input.Peers[j].PeerASN
		}
		return input.Peers[i].PeerIP < input.Peers[j].PeerIP
	})
	sort.Slice(summary.Peers, func(i, j int) bool {
		if summary.Peers[i].PeerIP == summary.Peers[j].PeerIP {
			return summary.Peers[i].PeerASN < summary.Peers[j].PeerASN
		}
		return summary.Peers[i].PeerIP < summary.Peers[j].PeerIP
	})
	if err := validateHostConfig(input); err != nil {
		return empty, emptySummary, zero, err
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return empty, emptySummary, zero, ErrInvalid
	}
	digest := sha256.Sum256(raw)
	return input, summary, digest, nil
}

func validPeerAddr(addr netip.Addr) bool {
	return addr.IsValid() && !addr.Is4In6() && !addr.IsUnspecified() && !addr.IsMulticast() && addr.Zone() == ""
}

func printableASCII(value string) bool {
	for _, b := range []byte(value) {
		if b < 0x20 || b > 0x7e || b == '"' {
			return false
		}
	}
	return true
}

func normalizePrefixes(values []string, familyBits int, rejectDefault bool) ([]string, error) {
	out := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.IsValid() || prefix.Addr().IsUnspecified() && prefix.Bits() != 0 || prefix.Addr().IsMulticast() ||
			prefix != prefix.Masked() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" || rejectDefault && prefix.Bits() == 0 ||
			familyBits != 0 && (prefix.Addr().Is6() && familyBits != 128 || prefix.Addr().Is4() && familyBits != 32) {
			return nil, ErrInvalid
		}
		prefix = prefix.Masked()
		value := prefix.String()
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	if len(out) > maxPeerPrefixes {
		return nil, ErrConflict
	}
	return out, nil
}

func randomID() ([]byte, error) {
	value := make([]byte, 16)
	_, err := rand.Read(value)
	return value, err
}

func randomIDText() (string, error) {
	value, err := randomID()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func validID(value string) bool {
	if len(value) != 32 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validKey(value string) bool {
	return len(value) > 0 && len(value) <= 96 && utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

func validDigest(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validReason(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && utf8.ValidString(value) && len(value) <= 256 &&
		strings.IndexFunc(value, unicode.IsControl) < 0
}

func (s *Service) begin(ctx context.Context, readOnly bool) (*sql.Tx, error) {
	return s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: readOnly})
}

func authorizeNetwork(ctx context.Context, tx *sql.Tx, actor string) error {
	_, err := networkGrant(ctx, tx, actor, false)
	return err
}

// Read the live, platform-wide grant. Never infer administrator authority
// from an HTTP flag, the number of other grants, or the plan's author.
func networkGrant(ctx context.Context, tx *sql.Tx, actor string, lock bool) (bool, error) {
	if !validID(actor) {
		return false, ErrDenied
	}
	query := `SELECT r.role_key FROM staff_roles r JOIN identities i ON i.id=r.identity_id AND i.audience=r.audience
 WHERE r.identity_id=UNHEX(?) AND r.audience='staff' AND r.role_key IN ('network','superadmin') AND r.scope_id=UNHEX(REPEAT('00',16))
 AND i.state='active' AND (r.valid_until IS NULL OR r.valid_until>UTC_TIMESTAMP(6))
 ORDER BY (r.role_key='superadmin') DESC LIMIT 1`
	if lock {
		query += " LOCK IN SHARE MODE"
	}
	var role string
	err := tx.QueryRowContext(ctx, query, actor).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrDenied
	}
	return role == roleSuperadmin, err
}

func isDuplicate(err error) bool {
	var databaseError *mysql.MySQLError
	return errors.As(err, &databaseError) && databaseError.Number == 1062
}

func requireOne(result sql.Result) error {
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

func cloneStrings(values []string) []string { return append([]string(nil), values...) }

type requestIDKey struct{}

// WithRequestID attaches the canonical HTTP request identifier to audit rows.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, requestID)
}

func requestID(ctx context.Context) []byte {
	value, _ := ctx.Value(requestIDKey{}).(string)
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != 16 {
		raw, _ = randomID()
	}
	return raw
}
