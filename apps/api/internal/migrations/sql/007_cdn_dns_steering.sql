CREATE TABLE cdn_steering_policies (
  claim_id BINARY(16) PRIMARY KEY,
  connection_id BINARY(16) NOT NULL,
  ttl_seconds INT UNSIGNED NOT NULL,
  desired_digest BINARY(32),
  deleting BOOLEAN NOT NULL DEFAULT FALSE,
  state VARCHAR(24) NOT NULL DEFAULT 'pending',
  error_code VARCHAR(64),
  checked_at DATETIME(6),
  applied_at DATETIME(6),
  created_at DATETIME(6) NOT NULL,
  updated_at DATETIME(6) NOT NULL,
  KEY(checked_at,claim_id),
  FOREIGN KEY(claim_id) REFERENCES domain_claims(id),
  FOREIGN KEY(connection_id) REFERENCES dns_connections(id),
  CHECK(ttl_seconds BETWEEN 30 AND 86400),
  CHECK(state IN ('pending','active','degraded','failed'))
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
