package cdnlogs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	control "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/wafevidence"
	"github.com/go-sql-driver/mysql"
	"google.golang.org/protobuf/proto"
)

const (
	maxBatchBytes = 4 << 20
	maxBatchLines = 512
	CacheHit      = "HIT"
	CacheMiss     = "MISS"
	CacheBypass   = "BYPASS"
)

type Service struct {
	db      *sql.DB
	writers chan struct{}
}

func New(db *sql.DB) *Service { return &Service{db: db, writers: make(chan struct{}, 4)} }

func validID(value []byte) bool {
	if len(value) != 16 {
		return false
	}
	return !bytes.Equal(value, make([]byte, 16))
}

func validBatch(batch *control.CDNAccessBatch) bool {
	if batch == nil || !validID(batch.BatchId) || !validID(batch.AssignmentId) || !validID(batch.SiteId) ||
		batch.Sequence == 0 || batch.PolicyRevision == 0 || batch.FromUnixMs <= 0 ||
		batch.ToUnixMs < batch.FromUnixMs || batch.ToUnixMs-batch.FromUnixMs > int64(24*time.Hour/time.Millisecond) ||
		len(batch.Payload) == 0 || len(batch.Payload) > maxBatchBytes || len(batch.PayloadSha256) != sha256.Size ||
		len(batch.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	digest := sha256.Sum256(batch.Payload)
	return bytes.Equal(digest[:], batch.PayloadSha256)
}

func validLine(line *control.CDNAccessLine, from, to int64) bool {
	cacheValid := line != nil && (line.Cache == control.CDNAccessLine_CACHE_STATUS_HIT ||
		line.Cache == control.CDNAccessLine_CACHE_STATUS_MISS || line.Cache == control.CDNAccessLine_CACHE_STATUS_BYPASS)
	if line == nil || !wafevidence.Valid(line) || !validID(line.RequestId) || line.SampledAtUnixMs < from || line.SampledAtUnixMs > to ||
		line.Status < 100 || line.Status > 599 || !validMethod(line.Method) || line.DurationMs > 86_400_000 ||
		len(line.Path) < 1 || len(line.Path) > 2048 ||
		!utf8.ValidString(line.Path) || !strings.HasPrefix(line.Path, "/") || strings.ContainsAny(line.Path, "?#") ||
		strings.IndexFunc(line.Path, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 ||
		!cacheValid {
		return false
	}
	return true
}

func validMethod(value string) bool {
	if len(value) < 1 || len(value) > 16 {
		return false
	}
	for index := range len(value) {
		character := value[index]
		if character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' ||
			character >= '0' && character <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(character)) {
			continue
		}
		return false
	}
	return true
}

func cacheState(value control.CDNAccessLine_CacheStatus) string {
	switch value {
	case control.CDNAccessLine_CACHE_STATUS_HIT:
		return CacheHit
	case control.CDNAccessLine_CACHE_STATUS_MISS:
		return CacheMiss
	default:
		return CacheBypass
	}
}

func decodeLines(batch *control.CDNAccessBatch) ([]*control.CDNAccessLine, bool) {
	payload := new(control.CDNAccessLines)
	if proto.Unmarshal(batch.Payload, payload) != nil || len(payload.Lines) == 0 || len(payload.Lines) > maxBatchLines ||
		len(payload.ProtoReflect().GetUnknown()) != 0 {
		return nil, false
	}
	seen := make(map[[16]byte]bool, len(payload.Lines))
	for _, line := range payload.Lines {
		if !validLine(line, batch.FromUnixMs, batch.ToUnixMs) || len(line.ProtoReflect().GetUnknown()) != 0 {
			return nil, false
		}
		var id [16]byte
		copy(id[:], line.RequestId)
		if seen[id] {
			return nil, false
		}
		seen[id] = true
	}
	return payload.Lines, true
}

func isDuplicate(err error) bool {
	var value *mysql.MySQLError
	return errors.As(err, &value) && value.Number == 1062
}

// Ingest authenticates each batch against the exact historical CDN release
// that authorized it. The database acknowledgement is returned only after the
// immutable batch and every line commit in one transaction.
func (s *Service) Ingest(ctx context.Context, machineID []byte, batch *control.CDNAccessBatch) (*control.CDNAccessAck, error) {
	ack := &control.CDNAccessAck{}
	if batch != nil {
		ack.BatchId = bytes.Clone(batch.BatchId)
	}
	if s == nil || s.db == nil || !validID(machineID) || !validBatch(batch) {
		ack.Disposition = control.Disposition_QUARANTINE
		return ack, nil
	}
	if batch.ToUnixMs > time.Now().Add(5*time.Minute).UnixMilli() {
		ack.Disposition = control.Disposition_QUARANTINE
		return ack, nil
	}
	lines, valid := decodeLines(batch)
	if !valid {
		ack.Disposition = control.Disposition_QUARANTINE
		return ack, nil
	}
	// Limit pressure on the shared writer across all ingest streams.
	select {
	case s.writers <- struct{}{}:
		defer func() { <-s.writers }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	digest := sha256.Sum256(batch.Payload)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Match control-plane lock order. The batch insert needs a machine FK
	// lock, and a concurrent receipt locks that machine before assignments.
	var authorized int
	err = tx.QueryRowContext(ctx, "SELECT 1 FROM machines WHERE id=? LOCK IN SHARE MODE", machineID).Scan(&authorized)
	if errors.Is(err, sql.ErrNoRows) {
		ack.Disposition = control.Disposition_QUARANTINE
		return ack, nil
	}
	if err != nil {
		return nil, err
	}
	var siteRevision uint64
	err = tx.QueryRowContext(ctx, `SELECT s.site_revision FROM cdn_releases r
 JOIN assignments a ON a.id=r.assignment_id AND a.machine_id=r.machine_id
 JOIN cdn_release_sites s ON s.operation_id=r.operation_id
 JOIN cdn_sites site ON site.id=s.site_id AND site.project_id=s.project_id
 WHERE r.machine_id=? AND r.assignment_id=? AND s.site_id=? AND r.revision=? AND r.first_epoch IS NOT NULL LIMIT 1 FOR UPDATE`,
		machineID, batch.AssignmentId, batch.SiteId, batch.PolicyRevision).Scan(&siteRevision)
	if errors.Is(err, sql.ErrNoRows) {
		ack.Disposition = control.Disposition_QUARANTINE
		return ack, nil
	}
	if err != nil {
		return nil, err
	}
	var priorMachine, priorAssignment, priorSite, priorDigest []byte
	var priorSequence, priorRevision uint64
	var priorFrom, priorTo int64
	err = tx.QueryRowContext(ctx, `SELECT machine_id,assignment_id,site_id,sequence,payload_sha256,policy_revision,
 TIMESTAMPDIFF(MICROSECOND,'1970-01-01',range_from) DIV 1000,
 TIMESTAMPDIFF(MICROSECOND,'1970-01-01',range_to) DIV 1000
 FROM cdn_access_batches WHERE batch_id=? FOR UPDATE`, batch.BatchId).
		Scan(&priorMachine, &priorAssignment, &priorSite, &priorSequence, &priorDigest, &priorRevision, &priorFrom, &priorTo)
	if err == nil {
		if bytes.Equal(priorMachine, machineID) && bytes.Equal(priorAssignment, batch.AssignmentId) &&
			bytes.Equal(priorSite, batch.SiteId) && priorSequence == batch.Sequence && priorRevision == batch.PolicyRevision &&
			priorFrom == batch.FromUnixMs && priorTo == batch.ToUnixMs && bytes.Equal(priorDigest, digest[:]) {
			ack.Disposition = control.Disposition_DUPLICATE
		} else {
			ack.Disposition = control.Disposition_QUARANTINE
		}
		return ack, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var conflict int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_access_batches
 WHERE machine_id=? AND assignment_id=? AND site_id=? AND sequence=? FOR UPDATE`,
		machineID, batch.AssignmentId, batch.SiteId, batch.Sequence).Scan(&conflict)
	if err == nil {
		ack.Disposition = control.Disposition_QUARANTINE
		return ack, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cdn_access_batches
 (batch_id,machine_id,assignment_id,site_id,sequence,range_from,range_to,payload_sha256,policy_revision,received_at,summarized)
 VALUES(?,?,?,?,?,?,?,?,?,UTC_TIMESTAMP(6),TRUE)`, batch.BatchId, machineID, batch.AssignmentId, batch.SiteId,
		batch.Sequence, time.UnixMilli(batch.FromUnixMs).UTC(), time.UnixMilli(batch.ToUnixMs).UTC(), digest[:], batch.PolicyRevision)
	if err != nil {
		if isDuplicate(err) {
			ack.Disposition = control.Disposition_QUARANTINE
			return ack, nil
		}
		return nil, err
	}
	// Validation caps the batch at 512 rows. A single parameterized statement
	// keeps the transaction independent of per-line database round trips.
	const tuple = "(?,?,?,?,?,?,?,?,?,?)"
	args := make([]any, 0, 10*len(lines))
	for ordinal, line := range lines {
		args = append(args, batch.BatchId, ordinal, line.RequestId, time.UnixMilli(line.SampledAtUnixMs).UTC(),
			line.Status, line.Method, []byte(RedactPath(line.Path)), line.DeliveredBytes, cacheState(line.Cache), line.DurationMs)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cdn_access_logs
 (batch_id,ordinal,request_id,sampled_at,status,method,path,delivered_bytes,cache_state,duration_ms)
 VALUES `+strings.Repeat(tuple+",", len(lines)-1)+tuple, args...)
	if err != nil {
		if isDuplicate(err) {
			ack.Disposition = control.Disposition_QUARANTINE
			return ack, nil
		}
		return nil, err
	}
	if err = storeWAF(ctx, tx, batch.SiteId, siteRevision, lines); err != nil {
		if errors.Is(err, errBadWAF) {
			ack.Disposition = control.Disposition_QUARANTINE
			return ack, nil
		}
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cdn_access_hours(site_id,hour_start,cache_state,requests,delivered_bytes)
 SELECT ?, DATE_FORMAT(sampled_at,'%Y-%m-%d %H:00:00') AS h,cache_state,COUNT(*),SUM(delivered_bytes)
 FROM cdn_access_logs WHERE batch_id=? GROUP BY h,cache_state ORDER BY h,cache_state
 ON DUPLICATE KEY UPDATE requests=cdn_access_hours.requests+VALUES(requests),
 delivered_bytes=cdn_access_hours.delivered_bytes+VALUES(delivered_bytes)`, batch.SiteId, batch.BatchId)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	ack.Disposition = control.Disposition_STORED
	return ack, nil
}

// RedactPath also protects reads of older logs and uploads from older workers.
// Match the decoded root segment, including paths normalized by a reverse proxy.
func RedactPath(path string) string {
	decoded, err := url.PathUnescape(path)
	if err != nil {
		return "/[redacted]"
	}
	depth := 0
	for part := range strings.SplitSeq(decoded, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			depth = max(0, depth-1)
		default:
			if depth == 0 && part == "s" {
				return "/s/[redacted]"
			}
			depth++
		}
	}
	return path
}
