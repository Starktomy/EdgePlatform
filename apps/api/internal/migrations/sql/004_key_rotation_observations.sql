CREATE TABLE platform_key_observations (
  replica_id BINARY(16) NOT NULL,
  purpose VARCHAR(32) NOT NULL,
  state VARCHAR(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  digest BINARY(32) NOT NULL,
  trust_digest BINARY(32),
  observed_at DATETIME(6) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  PRIMARY KEY(replica_id,purpose,state),
  KEY(purpose,state,expires_at),
  KEY(expires_at),
  CHECK(purpose IN ('web','control','machine_ca')),
  CHECK(state IN ('active','staged')),
  CHECK((purpose='machine_ca' AND trust_digest IS NOT NULL) OR
        (purpose<>'machine_ca' AND trust_digest IS NULL))
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
