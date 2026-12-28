// Package dbwriter verifies the identity of every new connection to the
// shared application pool, including after the writer address changes.
package dbwriter

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql/driver"
	"errors"
	"fmt"
	"time"
)

var ErrUnavailable = errors.New("database writer unavailable")

const IdentityQuery = `SELECT digest FROM settings_versions
 WHERE category='edge-api.cluster' AND revision=1 AND config_ref='edge-api/cluster/v1' AND @@GLOBAL.read_only=0`

type Connector struct {
	driver.Connector
	Digest []byte
}

// Connect runs before the connection can be used by any HTTP, gRPC or
// background worker. Use the physical connection itself for the check.
func (c Connector) Connect(ctx context.Context) (driver.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if err = check(ctx, conn, c.Digest); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return conn, nil
}

func check(ctx context.Context, conn driver.Conn, digest []byte) error {
	query, ok := conn.(driver.QueryerContext)
	if !ok {
		return errors.New("database driver cannot verify the writer")
	}
	rows, err := query.QueryContext(ctx, IdentityQuery, nil)
	if err != nil {
		return err
	}
	var row [1]driver.Value
	if err := rows.Next(row[:]); err != nil {
		_ = rows.Close()
		return errors.New("missing cluster identity or read-only writer")
	}
	stored, ok := row[0].([]byte)
	if !ok || len(digest) != sha256.Size || !hmac.Equal(stored, digest) {
		_ = rows.Close()
		return errors.New("unexpected database cluster identity")
	}
	return rows.Close()
}
