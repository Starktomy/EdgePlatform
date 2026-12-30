package machinestream

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"time"

	pb "edge.local/platform/contracts/gen/control/v1"
	sec "edge.local/platform/contracts/security"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// SyncSecurity commits the bounded report before acknowledging it. Reports
// never create rules, including when sent by a compromised enrolled machine.
func (s *Service) SyncSecurity(ctx context.Context, machine, cert []byte, in *pb.SecurityReport) (*pb.SecuritySnapshot, error) {
	key := sec.SigningKey(s.secret)
	if key == nil {
		return nil, status.Error(codes.Unavailable, "security key unavailable")
	}
	var report sec.Report
	if in == nil || sec.Decode(in.ReportJson, &report) != nil || !report.Valid(time.Now()) {
		return nil, status.Error(codes.InvalidArgument, "invalid security report")
	}
	tx, err := s.transaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = s.verifyLeaseSession(ctx, tx, machine, cert, in.Session); err != nil {
		return nil, err
	}
	plan := sec.Plan{Version: 1, Machine: hex.EncodeToString(machine), Rules: []sec.Rule{}}
	if err = tx.QueryRowContext(ctx, `SELECT revision,UNIX_TIMESTAMP() FROM security_revision WHERE singleton=1 LOCK IN SHARE MODE`).Scan(&plan.Revision, &plan.Issued); err != nil {
		return nil, err
	}
	if report.Revision > plan.Revision {
		return nil, status.Error(codes.FailedPrecondition, "security revision regressed")
	}
	for _, e := range report.Events {
		ip := netip.MustParseAddr(e.Source)
		bits := 48
		if ip.Is4() {
			bits = 24
		}
		// Store only the network. A keyed digest detects changed replays without
		// storing the host IP or an enumerable unsalted hash of it.
		network := netip.PrefixFrom(ip, bits).Masked().String()
		raw, _ := json.Marshal(e)
		mac := hmac.New(sha256.New, s.secret)
		mac.Write([]byte("security-event-v1"))
		mac.Write(machine)
		mac.Write(raw)
		digest := mac.Sum(nil)
		_, err = tx.ExecContext(ctx, `INSERT INTO security_events(machine_id,event_id,sampled_unix,kind,source_network,occurrences,action,until_unix,digest)
  VALUES(?,UNHEX(?),?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE event_id=event_id`, machine, e.ID, e.Time, e.Kind, network, e.Count, e.Action, e.Until, digest)
		if err != nil {
			return nil, err
		}
		var stored []byte
		if err = tx.QueryRowContext(ctx, `SELECT digest FROM security_events WHERE machine_id=? AND event_id=UNHEX(?)`, machine, e.ID).Scan(&stored); err != nil {
			return nil, err
		}
		if !bytes.Equal(stored, digest) {
			return nil, status.Error(codes.AlreadyExists, "security event conflict")
		}
	}
	report.Events = nil
	data, _ := json.Marshal(report)
	_, err = tx.ExecContext(ctx, `INSERT INTO security_receipts(machine_id,report,seen_unix) VALUES(?,?,?)
 ON DUPLICATE KEY UPDATE report=VALUES(report),seen_unix=VALUES(seen_unix)`, machine, data, plan.Issued)
	if err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM security_events WHERE sampled_unix<? ORDER BY sampled_unix LIMIT 128`, plan.Issued-30*86400); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT r.definition FROM security_targets t JOIN security_rules r ON r.id=t.rule_id
 WHERE t.machine_id=? AND r.expires_unix>? AND r.revoked_revision IS NULL ORDER BY r.revision LIMIT 257`, machine, plan.Issued)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var data []byte
		var rule sec.Rule
		if err = rows.Scan(&data); err != nil {
			return nil, err
		}
		if sec.Decode(data, &rule) != nil || !rule.Valid() || len(plan.Rules) >= sec.MaxRules {
			return nil, sec.ErrInvalid
		}
		plan.Rules = append(plan.Rules, rule)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	data, err = json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return &pb.SecuritySnapshot{PlanJson: data, Signature: ed25519.Sign(key, data), PublicKey: key.Public().(ed25519.PublicKey)}, nil
}
