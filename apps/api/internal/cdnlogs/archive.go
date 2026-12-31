package cdnlogs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Archives deliberately exclude WAF events, their source lines, and reviews.
// Their restrictive foreign keys are the final guard against concurrent writes.
// The immutable batch, original payload digest, sequence and totals stay online.
type archive struct {
	Version int
	Batch   string
	Lines   []archiveLine
}

type archiveLine struct {
	Ordinal             uint16
	RequestID           []byte
	SampledAt           time.Time
	Status              uint16
	Method, Path, Cache string
	DeliveredBytes      uint64
	DurationMS          uint32
}

func archiveDir(dir string) error {
	dir = filepath.Clean(dir)
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !filepath.IsAbs(dir) || !info.IsDir() || info.Mode().Perm() != 0700 || !ok || owner.Uid != uint32(os.Geteuid()) {
		return errors.New("CDN archive requires an absolute, private 0700 directory")
	}
	return nil
}

func archivePath(dir string, id []byte) string {
	return filepath.Join(dir, hex.EncodeToString(id)+".json")
}

// A successful command must leave a complete, synced, verified file. Never
// replace an existing file on retry, including a divergent earlier export.
func storeArchive(dir string, id, raw []byte) error {
	temp, err := os.CreateTemp(dir, ".cdn-archive-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err = temp.Write(raw); err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	if err = os.Link(temp.Name(), archivePath(dir, id)); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	root, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.Sync()
}

func readArchive(dir string, id []byte) ([]byte, error) {
	path := archivePath(dir, id)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() <= 0 || info.Size() > 8<<20 {
		return nil, errors.New("unsafe CDN archive file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(opened, info) {
		return nil, errors.New("CDN archive file changed")
	}
	return io.ReadAll(io.LimitReader(file, info.Size()+1))
}

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func archiveData(ctx context.Context, db queryer, id []byte) ([]byte, int64, error) {
	rows, err := db.QueryContext(ctx, `SELECT l.ordinal,l.request_id,l.sampled_at,l.status,l.method,l.path,l.cache_state,l.delivered_bytes,l.duration_ms
FROM cdn_access_logs l WHERE l.batch_id=? AND NOT EXISTS(SELECT 1 FROM cdn_waf_events w WHERE w.request_id=l.request_id)
ORDER BY l.ordinal`, id)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	payload := archive{Version: 1, Batch: hex.EncodeToString(id), Lines: []archiveLine{}}
	for rows.Next() {
		var l archiveLine
		if err = rows.Scan(&l.Ordinal, &l.RequestID, &l.SampledAt, &l.Status, &l.Method, &l.Path, &l.Cache, &l.DeliveredBytes, &l.DurationMS); err != nil {
			return nil, 0, err
		}
		l.Path = RedactPath(l.Path)
		payload.Lines = append(payload.Lines, l)
	}
	if err = rows.Err(); err != nil {
		return nil, 0, err
	}
	raw, err := json.Marshal(payload)
	return raw, int64(len(payload.Lines)), err
}

// Archive processes a bounded number of batches, one transaction each. Export
// and pruning are separate operations. Prune always requires a prior export.
func (s *Service) Archive(ctx context.Context, dir string, days, limit int, prune bool) (int, error) {
	if days < 2 || days > 36500 || limit < 1 || limit > 512 {
		return 0, errors.New("invalid CDN archive retention or batch limit")
	}
	if err := archiveDir(dir); err != nil {
		return 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT batch_id FROM cdn_access_batches
WHERE archived_at IS NULL AND range_to<UTC_TIMESTAMP(6)-INTERVAL ? DAY
AND received_at<UTC_TIMESTAMP(6)-INTERVAL ? DAY AND (archive_sha256 IS NOT NULL)=?
ORDER BY range_to,batch_id LIMIT ?`, days, days, prune, limit)
	if err != nil {
		return 0, err
	}
	var ids [][]byte
	for rows.Next() {
		var id []byte
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err = rows.Close(); err != nil {
		return 0, err
	}
	if err = rows.Err(); err != nil {
		return 0, err
	}
	for i, id := range ids {
		if err = s.archiveBatch(ctx, dir, id, days, prune); err != nil {
			return i, fmt.Errorf("CDN archive batch %x: %w", id, err)
		}
	}
	return len(ids), nil
}

func (s *Service) archiveBatch(ctx context.Context, dir string, id []byte, days int, prune bool) error {
	if !prune {
		data, _, err := archiveData(ctx, s.db, id)
		if err != nil {
			return err
		}
		if err = storeArchive(dir, id, data); err != nil {
			return err
		}
	}
	raw, err := readArchive(dir, id)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var prior []byte
	if err = tx.QueryRowContext(ctx, `SELECT archive_sha256 FROM cdn_access_batches WHERE batch_id=? AND archived_at IS NULL
AND range_to<UTC_TIMESTAMP(6)-INTERVAL ? DAY AND received_at<UTC_TIMESTAMP(6)-INTERVAL ? DAY FOR UPDATE`, id, days, days).Scan(&prior); err != nil {
		return err
	}
	if (prune || len(prior) > 0) && !bytes.Equal(prior, digest[:]) {
		return errors.New("archive digest mismatch")
	}
	live, n, err := archiveData(ctx, tx, id)
	if err != nil {
		return err
	}
	if !bytes.Equal(live, raw) {
		return errors.New("archive does not match online records")
	}
	if prune {
		removed, err := tx.ExecContext(ctx, `DELETE FROM cdn_access_logs WHERE batch_id=?
AND NOT EXISTS(SELECT 1 FROM cdn_waf_events w WHERE w.request_id=cdn_access_logs.request_id)`, id)
		if err != nil {
			return err
		}
		if count, err := removed.RowsAffected(); err != nil || count != n {
			return errors.New("archive membership changed")
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE cdn_access_batches SET archive_sha256=?,archived_at=IF(?,UTC_TIMESTAMP(6),NULL) WHERE batch_id=?`, digest[:], prune, id); err != nil {
		return err
	}
	return tx.Commit()
}

// RestoreArchive restores only the original ordinals of a previously archived
// batch. The batch digest and the online meter and cache totals never change.
func (s *Service) RestoreArchive(ctx context.Context, dir, batch string) error {
	if err := archiveDir(dir); err != nil {
		return err
	}
	id, err := hex.DecodeString(batch)
	if err != nil || len(id) != 16 {
		return errors.New("expected a 16-byte hexadecimal batch id")
	}
	raw, err := readArchive(dir, id)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var known []byte
	if err = tx.QueryRowContext(ctx, "SELECT archive_sha256 FROM cdn_access_batches WHERE batch_id=? AND archived_at IS NOT NULL FOR UPDATE", id).Scan(&known); err != nil {
		return err
	}
	var data archive
	if !bytes.Equal(known, digest[:]) || json.Unmarshal(raw, &data) != nil || data.Version != 1 || data.Batch != hex.EncodeToString(id) || len(data.Lines) > maxBatchLines {
		return errors.New("invalid CDN archive")
	}
	for _, l := range data.Lines {
		if _, err = tx.ExecContext(ctx, `INSERT INTO cdn_access_logs
(batch_id,ordinal,request_id,sampled_at,status,method,path,delivered_bytes,cache_state,duration_ms)
VALUES (?,?,?,?,?,?,?,?,?,?)`, id, l.Ordinal, l.RequestID, l.SampledAt, l.Status, l.Method, l.Path, l.DeliveredBytes, l.Cache, l.DurationMS); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE cdn_access_batches SET archived_at=NULL,archive_sha256=NULL WHERE batch_id=?", id); err != nil {
		return err
	}
	return tx.Commit()
}
