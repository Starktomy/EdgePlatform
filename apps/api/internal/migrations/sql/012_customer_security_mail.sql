CREATE TABLE customer_security_mail (
  id BINARY(16) PRIMARY KEY,
  identity_id BINARY(16) NULL,
  auth_epoch BIGINT UNSIGNED NOT NULL,
  purpose VARCHAR(32) NOT NULL,
  destination_digest BINARY(32) NOT NULL,
  recovery_minute BIGINT UNSIGNED NULL,
  state VARCHAR(16) NOT NULL,
  attempts INT UNSIGNED NOT NULL DEFAULT 0,
  created_at DATETIME(6) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  next_try DATETIME(6) NULL,
  delivered_at DATETIME(6) NULL,
  UNIQUE(destination_digest,recovery_minute),
  KEY(state,next_try,id),
  KEY(identity_id,created_at),
  FOREIGN KEY(identity_id) REFERENCES identities(id),
  CHECK(purpose IN ('recover','password_changed')),
  CHECK((purpose='recover')=(recovery_minute IS NOT NULL)),
  CHECK(state IN ('queued','sent','discarded','failed')),
  CHECK((state='queued')=(next_try IS NOT NULL)),
  CHECK((state='sent')=(delivered_at IS NOT NULL)),
  CHECK(expires_at>created_at)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE login_sessions
  ADD KEY(identity_id,audience,auth_epoch,revoked_at,id);
