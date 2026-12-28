CREATE TABLE platform_key_versions (
  id BINARY(16) PRIMARY KEY,
  purpose VARCHAR(32) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  digest BINARY(32) NOT NULL,
  state VARCHAR(16) NOT NULL,
  created_at DATETIME(6) NOT NULL,
  activated_at DATETIME(6),
  retired_at DATETIME(6),
  UNIQUE(purpose,revision),
  UNIQUE(purpose,digest),
  CHECK(purpose IN ('web','control','machine_ca')),
  CHECK(state IN ('staged','active','retiring','retired')),
  CHECK((state='staged' AND activated_at IS NULL AND retired_at IS NULL) OR
        (state='active' AND activated_at IS NOT NULL AND retired_at IS NULL) OR
        (state='retiring' AND activated_at IS NOT NULL AND retired_at IS NULL) OR
        (state='retired' AND activated_at IS NOT NULL AND retired_at IS NOT NULL))
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE backup_manifests (
  id BINARY(16) PRIMARY KEY,
  kind VARCHAR(32) NOT NULL,
  storage_ref VARBINARY(512) NOT NULL,
  sha256 BINARY(32) NOT NULL,
  position_key VARBINARY(128) NOT NULL,
  created_at DATETIME(6) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  verified_at DATETIME(6),
  state VARCHAR(24) NOT NULL,
  UNIQUE(sha256),
  KEY(state,expires_at),
  CHECK(kind IN ('logical','physical','incremental')),
  CHECK(state IN ('created','verified','expired','failed'))
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE platform_releases (
  id BINARY(16) PRIMARY KEY,
  component VARCHAR(32) NOT NULL,
  version_key VARCHAR(96) NOT NULL,
  artifact_ref VARBINARY(512) NOT NULL,
  sha256 BINARY(32) NOT NULL,
  signature BLOB NOT NULL,
  min_schema_version INT UNSIGNED NOT NULL,
  published_at DATETIME(6) NOT NULL,
  revoked_at DATETIME(6),
  UNIQUE(component,version_key),
  UNIQUE(component,sha256),
  KEY(component,published_at),
  CHECK(component IN ('edge_api','edge_node','edge_router','edge_proxy','edge_cdn'))
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
