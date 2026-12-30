package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"edge.local/platform/apps/api/internal/identity"
	"edge.local/platform/apps/api/internal/privatefile"
)

// The credentials become durable before a grant is committed. Only the
// one-shot migration process can see this directory, never the web server.
func bootstrapAdmin(ctx context.Context, conn *sql.Conn, path string) error {
	login := "admin-" + hex.EncodeToString(randomKey()[:8]) + "@edge.invalid"
	password := base64.RawURLEncoding.EncodeToString(randomKey())
	data, err := json.MarshalIndent(map[string]string{"email": login, "password": password}, "", "  ")
	if err != nil {
		return err
	}
	defer clear(data)
	if err := privatefile.CreateAtomic(path, append(data, '\n'), 0400); err != nil {
		return fmt.Errorf("could not save initial credentials, create the first superadmin with create-staff before starting EdgeAPI: %w", err)
	}
	if err := identity.CreateInitialAdmin(ctx, conn, login, password); err != nil {
		return errors.New("could not confirm the initial superadmin, verify the staff account before starting EdgeAPI")
	}
	fmt.Println("Initial superadmin credentials saved to", path)
	return nil
}
