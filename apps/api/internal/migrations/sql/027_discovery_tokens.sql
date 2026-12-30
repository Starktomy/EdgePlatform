CREATE TABLE discovery_tokens (
  id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  token_digest BINARY(32) NOT NULL UNIQUE,
  name_prefix VARCHAR(64) NOT NULL,
  fault_domain VARCHAR(96) NOT NULL,
  max_uses INT UNSIGNED NOT NULL,
  used_count INT UNSIGNED NOT NULL DEFAULT 0,
  expires_at DATETIME(6) NOT NULL,
  revoked_at DATETIME(6),
  created_by BINARY(16) NOT NULL,
  created_at DATETIME(6) NOT NULL,
  CHECK(max_uses>=1 AND max_uses<=100),
  CHECK(used_count<=max_uses),
  KEY(org_id,expires_at)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
