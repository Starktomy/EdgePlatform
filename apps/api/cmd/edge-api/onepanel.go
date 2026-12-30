package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"edge.local/platform/apps/api/internal/dbwriter"
	"edge.local/platform/apps/api/internal/platformsettings"
)

// importPanelIdentity is an explicit offline upgrade for the previous 1Panel
// HTTP template. Its JSON omitted the three public names. Recover the writer
// binding only after matching all active keys and the signed control leaf.
func (c serviceConfig) importPanelIdentity(ctx context.Context, db *sql.DB) error {
	if c.ClusterID != "" || c.Control.Managed || len(c.Control.Endpoints) != 0 ||
		c.Control.Listen != "0.0.0.0:7443" || c.Portal.Origin != "" || c.Console.Origin != "" ||
		c.Portal.tlsEnabled() || c.Console.tlsEnabled() {
		return errors.New("expected a previous single-host 1Panel HTTP configuration")
	}
	state, err := readKeyState(ctx, db)
	if err != nil {
		return err
	}
	keys, roots, _, err := localKeySet(c.keyFiles(), state, time.Now())
	if err != nil {
		return err
	}
	defer keys.clearSecrets()
	serving, err := c.Control.listenerConfig.certificate()
	if err != nil {
		return err
	}
	if len(serving.Leaf.DNSNames) != 1 || len(serving.Leaf.IPAddresses) != 0 {
		return errors.New("expected one legacy control DNS name")
	}
	domain := serving.Leaf.DNSNames[0]
	if _, err = serving.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: domain}); err != nil {
		return err
	}
	var digest []byte
	if err = db.QueryRowContext(ctx, dbwriter.IdentityQuery).Scan(&digest); err != nil {
		return err
	}
	if len(digest) != sha256.Size {
		return errors.New("invalid legacy cluster identity")
	}
	c.ClusterID = hex.EncodeToString(digest)
	if _, err = c.proxyClusterID(); err != nil {
		return err
	}
	store, err := platformsettings.New(db, keys.Control, nil)
	if err != nil {
		return err
	}
	current, err := store.ControlDomain(ctx)
	if err != nil {
		return err
	}
	if current.Revision == 0 {
		next, err := current.Next(domain, false)
		if err != nil {
			return errors.New("invalid legacy control name")
		}
		if err = store.SaveControlDomain(ctx, make([]byte, 16), next); err != nil {
			return err
		}
	}
	// stdout is consumed by the host helper. No credentials leave the process.
	fmt.Println(c.ClusterID)
	return nil
}
