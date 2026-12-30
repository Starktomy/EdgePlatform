package cdn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
)

const versionConfigPrefix = "cdn-config:"

type versionMetadata struct {
	Label   string   `json:"label,omitempty"`
	Enabled bool     `json:"enabled"`
	Hosts   []string `json:"hosts,omitempty"`
}

type wafBindingRef struct {
	PolicyID string
	Priority uint32
	Mode     string
}

type versionSnapshot struct {
	ID       string
	Digest   string
	Metadata versionMetadata
	Known    bool
	Origins  []Origin
	WAF      []wafBindingRef
}

func snapshotDigest(label string, enabled bool, hosts []string, origins []Origin, bindings []wafBindingRef) [32]byte {
	hosts = append([]string(nil), hosts...)
	origins = append([]Origin(nil), origins...)
	bindings = append([]wafBindingRef(nil), bindings...)
	sort.Strings(hosts)
	sort.Slice(origins, func(i, j int) bool {
		left, right := origins[i], origins[j]
		if left.Scheme != right.Scheme {
			return left.Scheme < right.Scheme
		}
		if left.Host != right.Host {
			return left.Host < right.Host
		}
		if left.HostHeader != right.HostHeader {
			return left.HostHeader < right.HostHeader
		}
		if left.Port != right.Port {
			return left.Port < right.Port
		}
		if left.Weight != right.Weight {
			return left.Weight < right.Weight
		}
		return left.TLSName < right.TLSName
	})
	sort.Slice(bindings, func(i, j int) bool {
		if bindings[i].Priority != bindings[j].Priority {
			return bindings[i].Priority < bindings[j].Priority
		}
		if bindings[i].PolicyID != bindings[j].PolicyID {
			return bindings[i].PolicyID < bindings[j].PolicyID
		}
		return bindings[i].Mode < bindings[j].Mode
	})

	hash := sha256.New()
	hash.Write([]byte("cdn-site-v2\n"))
	fmt.Fprintf(hash, "%d:%s\n%d\n", len(label), label, boolByte(enabled))
	for _, host := range hosts {
		fmt.Fprintf(hash, "D%d:%s\n", len(host), host)
	}
	for _, origin := range origins {
		fmt.Fprintf(hash, "O%d:%s|%d:%s|%d:%s|%d|%d|%d:%s\n", len(origin.Scheme), origin.Scheme,
			len(origin.Host), origin.Host, len(origin.HostHeader), origin.HostHeader,
			origin.Port, origin.Weight, len(origin.TLSName), origin.TLSName)
	}
	for _, binding := range bindings {
		fmt.Fprintf(hash, "W%d:%s|%d|%s\n", len(binding.PolicyID), binding.PolicyID, binding.Priority, binding.Mode)
	}
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func encodeVersionConfig(digest [32]byte, metadata versionMetadata) []byte {
	prefix := versionConfigPrefix + hex.EncodeToString(digest[:]) + ":"
	candidates := []versionMetadata{metadata}
	if len(metadata.Hosts) > 0 {
		candidates = append(candidates, versionMetadata{Label: metadata.Label, Enabled: metadata.Enabled})
	}
	if metadata.Label != "" {
		candidates = append(candidates, versionMetadata{Enabled: metadata.Enabled})
	}
	for _, candidate := range candidates {
		raw, err := json.Marshal(candidate)
		if err == nil && len(prefix)+len(raw) <= 512 {
			return append([]byte(prefix), raw...)
		}
	}
	return []byte(prefix + `{"enabled":false}`)
}

func decodeVersionConfig(raw []byte, fallback versionMetadata) (versionMetadata, bool) {
	value := string(raw)
	if len(value) <= len(versionConfigPrefix) || value[:len(versionConfigPrefix)] != versionConfigPrefix {
		return fallback, false
	}
	rest := value[len(versionConfigPrefix):]
	if len(rest) <= 65 || rest[64] != ':' {
		return fallback, false
	}
	var metadata versionMetadata
	if json.Unmarshal([]byte(rest[65:]), &metadata) != nil {
		return fallback, false
	}
	metadata.Hosts = append([]string(nil), metadata.Hosts...)
	sort.Strings(metadata.Hosts)
	return metadata, true
}

func insertSnapshotVersion(ctx context.Context, tx *sql.Tx, siteID string, revision, base uint64,
	label string, enabled bool, hosts []string, origins []Origin, bindings []wafBindingRef) (string, [32]byte, error) {
	hosts = append([]string(nil), hosts...)
	sort.Strings(hosts)
	bindings = append([]wafBindingRef(nil), bindings...)
	sort.Slice(bindings, func(i, j int) bool {
		if bindings[i].Priority != bindings[j].Priority {
			return bindings[i].Priority < bindings[j].Priority
		}
		return bindings[i].PolicyID < bindings[j].PolicyID
	})
	digest := snapshotDigest(label, enabled, hosts, origins, bindings)
	versionID, err := newID()
	if err != nil {
		return "", [32]byte{}, err
	}
	ref := encodeVersionConfig(digest, versionMetadata{Label: label, Enabled: enabled, Hosts: hosts})
	_, err = tx.ExecContext(ctx, `INSERT INTO site_versions
 (id,site_id,revision,base_rev,digest,config_ref,state)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,?, 'draft')`, versionID, siteID, revision, base, digest[:], ref)
	if err != nil {
		return "", [32]byte{}, err
	}
	for _, origin := range origins {
		originID, err := newID()
		if err != nil {
			return "", [32]byte{}, err
		}
		scheme := origin.Scheme
		if scheme == "h3" {
			scheme = "https"
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO origins
 (id,version_id,scheme,host,port,host_header,tls_name,weight,probe_path,http3)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,?,?,?, '/',?)`, originID, versionID, scheme, origin.Host,
			uint16(origin.Port), origin.HostHeader, nullString(origin.TLSName), origin.Weight, origin.Scheme == "h3")
		if err != nil {
			return "", [32]byte{}, err
		}
	}
	for _, binding := range bindings {
		bindingID, err := newID()
		if err != nil {
			return "", [32]byte{}, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO waf_bindings(id,version_id,policy_id,priority,mode_key)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?)`, bindingID, versionID, binding.PolicyID, binding.Priority, binding.Mode)
		if err != nil {
			return "", [32]byte{}, err
		}
	}
	return versionID, digest, nil
}

func loadVersionBindingsTx(ctx context.Context, tx *sql.Tx, versionID string) ([]wafBindingRef, error) {
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(policy_id)),priority,mode_key FROM waf_bindings
 WHERE version_id=UNHEX(?) ORDER BY priority,policy_id`, versionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	bindings := make([]wafBindingRef, 0)
	for rows.Next() {
		var binding wafBindingRef
		if err := rows.Scan(&binding.PolicyID, &binding.Priority, &binding.Mode); err != nil {
			return nil, err
		}
		bindings = append(bindings, binding)
	}
	return bindings, rows.Err()
}

func loadVersionSnapshotTx(ctx context.Context, tx *sql.Tx, siteID string, revision uint64) (versionSnapshot, error) {
	var snapshot versionSnapshot
	var digest, config []byte
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),digest,config_ref FROM site_versions
 WHERE site_id=UNHEX(?) AND revision=?`, siteID, revision).Scan(&snapshot.ID, &digest, &config)
	if errors.Is(err, sql.ErrNoRows) {
		return versionSnapshot{}, ErrNotFound
	}
	if err != nil {
		return versionSnapshot{}, err
	}
	if len(digest) != sha256.Size {
		return versionSnapshot{}, ErrInvalid
	}
	snapshot.Digest = hex.EncodeToString(digest)
	snapshot.Metadata, snapshot.Known = decodeVersionConfig(config, versionMetadata{})
	snapshot.Origins, err = loadOrigins(ctx, tx, snapshot.ID)
	if err != nil {
		return versionSnapshot{}, err
	}
	snapshot.WAF, err = loadVersionBindingsTx(ctx, tx, snapshot.ID)
	if err != nil {
		return versionSnapshot{}, err
	}
	return snapshot, nil
}

func parseRevision(value string) (uint64, error) {
	revision, err := strconv.ParseUint(value, 10, 64)
	if err != nil || revision == 0 {
		return 0, ErrInvalid
	}
	return revision, nil
}
