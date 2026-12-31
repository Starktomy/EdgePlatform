-- Activating an operator-created, CDN-only pool is an explicit operation.
-- Neither existing pool memberships nor placement identities are replaced.
CREATE TABLE cdn_clusters (
  pool_id BINARY(16) PRIMARY KEY,
  org_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  CHECK(revision>0),
  FOREIGN KEY(pool_id) REFERENCES machine_pools(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE cdn_cluster_members (
  member_id BINARY(16) PRIMARY KEY,
  enabled BOOLEAN NOT NULL,
  listeners JSON NOT NULL,
  priority SMALLINT UNSIGNED NOT NULL,
  site_limit SMALLINT UNSIGNED NOT NULL,
  CHECK(priority BETWEEN 1 AND 1000),
  CHECK(site_limit BETWEEN 1 AND 128),
  FOREIGN KEY(member_id) REFERENCES pool_members(id) ON DELETE CASCADE
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE cdn_placements
  ADD COLUMN manual_source BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN drain_since DATETIME(6) NULL;

-- Capture the approved sources independently of subsequent membership edits.
CREATE TABLE cdn_placement_clusters (
  placement_id BINARY(16) NOT NULL,
  pool_id BINARY(16) NOT NULL,
  region VARCHAR(96) NOT NULL,
  weight INT UNSIGNED NOT NULL,
  priority SMALLINT UNSIGNED NOT NULL,
  PRIMARY KEY(placement_id,pool_id),
  FOREIGN KEY(placement_id) REFERENCES cdn_placements(id) ON DELETE CASCADE,
  FOREIGN KEY(pool_id) REFERENCES cdn_clusters(pool_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- A bounded, immutable approval plus a cursor, fenced by site revision,
-- membership revisions, approved hosts and the worker's release receipt.
CREATE TABLE cdn_distributions (
  site_id BINARY(16) PRIMARY KEY,
  revision BIGINT UNSIGNED NOT NULL,
  actor_id BINARY(16) NOT NULL,
  approval JSON NOT NULL,
  phase VARCHAR(32) NOT NULL,
  next_check DATETIME(6) NULL,
  await_machine BINARY(16) NULL,
  await_revision BIGINT UNSIGNED NULL,
  withdrawing BOOLEAN NOT NULL DEFAULT FALSE,
  detail VARCHAR(256) NOT NULL DEFAULT '',
  KEY(next_check,site_id),
  FOREIGN KEY(site_id) REFERENCES cdn_sites(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE cdn_distribution_pools (
  site_id BINARY(16) NOT NULL,
  pool_id BINARY(16) NOT NULL,
  cluster_revision BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY(site_id,pool_id),
  FOREIGN KEY(site_id) REFERENCES cdn_distributions(site_id) ON DELETE CASCADE,
  FOREIGN KEY(pool_id) REFERENCES cdn_clusters(pool_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
