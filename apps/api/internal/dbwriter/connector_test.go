package dbwriter

import (
	"bytes"
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"testing"
)

type connection struct {
	driver.Conn
	driver.Connector
	digest []byte
	closed bool
	rows   result
}

type result struct {
	driver.Rows
	digest []byte
	closed bool
}

func (c *connection) Connect(ctx context.Context) (driver.Conn, error) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("missing connection deadline")
	}
	return c, nil
}

func (c *connection) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if query != IdentityQuery || len(args) != 0 || ctx.Err() != nil {
		return nil, errors.New("unexpected query")
	}
	c.rows.digest = c.digest
	return &c.rows, nil
}

func (c *connection) Close() error {
	c.closed = true
	return nil
}

func (r *result) Next(values []driver.Value) error {
	if r.digest == nil {
		return io.EOF
	}
	values[0] = r.digest
	r.digest = nil
	return nil
}

func (r *result) Close() error {
	r.closed = true
	return nil
}

func TestConnectorRejectsUnexpectedWriters(t *testing.T) {
	expected := bytes.Repeat([]byte{1}, 32)
	for _, tc := range []struct {
		name   string
		stored []byte
		valid  bool
	}{
		{"matching", expected, true},
		{"read-only or uninitialized", nil, false},
		{"wrong cluster", bytes.Repeat([]byte{2}, 32), false},
		{"truncated marker", expected[:31], false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &connection{digest: tc.stored}
			guard := Connector{Connector: c, Digest: expected}
			got, err := guard.Connect(t.Context())
			if tc.valid {
				if err != nil || got != c || c.closed {
					t.Fatal("valid writer rejected", err)
				}
			} else if got != nil || !errors.Is(err, ErrUnavailable) || !c.closed {
				t.Fatal("unsafe database connection escaped the gate", err)
			}
			if !c.rows.closed {
				t.Fatal("identity result was not closed")
			}
		})
	}
}
