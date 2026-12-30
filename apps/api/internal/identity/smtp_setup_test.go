package identity

import (
	"testing"
	"time"
)

func TestSMTPSetupRequiresLocalProofAndActiveSuperadmin(t *testing.T) {
	db := testDB(t)
	ctx := t.Context()
	service := New(db, randomBytes(32), nil)
	const admin, other, password = "admin@example.test", "machine@example.test", "synthetic-test-password"
	check(t, service.CreateSuperadmin(ctx, admin, password))
	check(t, service.CreateMachineOperator(ctx, other, password))
	_, err := service.SMTPSetupCode(ctx, other)
	denied(t, err)
	proof, err := service.SMTPSetupCode(ctx, admin)
	check(t, err)
	account, err := service.VerifySMTPSetup(ctx, admin, password, proof)
	check(t, err)
	if account.Email != admin || len(account.ID) != 32 || account.SessionID != "" || account.CSRFToken != "" {
		t.Fatal("SMTP proof should identify only its owner")
	}
	credentials, err := service.checkPassword(ctx, staff, admin, password)
	check(t, err)
	expired := service.smtpSetupProof(credentials.verified, admin, time.Now().Add(-time.Minute).Unix())
	for _, attempt := range [][3]string{{other, password, proof}, {admin, password + "x", proof}, {admin, password, expired}, {admin, password, proof + "x"}} {
		_, err = service.VerifySMTPSetup(ctx, attempt[0], attempt[1], attempt[2])
		denied(t, err)
	}
	_, err = db.Exec("UPDATE identities SET auth_epoch=auth_epoch+1 WHERE email_key=?", admin)
	check(t, err)
	_, err = service.VerifySMTPSetup(ctx, admin, password, proof)
	denied(t, err)
	proof, err = service.SMTPSetupCode(ctx, admin)
	check(t, err)
	_, err = db.Exec("DELETE FROM staff_roles WHERE role_key='superadmin'")
	check(t, err)
	_, err = service.VerifySMTPSetup(ctx, admin, password, proof)
	denied(t, err)
	var sessions int
	check(t, db.QueryRow("SELECT COUNT(*) FROM login_sessions").Scan(&sessions))
	if sessions != 0 {
		t.Fatal("setup created a staff session")
	}
}
