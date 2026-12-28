CREATE TABLE cdn_access_batches (
  batch_id BINARY(16) PRIMARY KEY,
  machine_id BINARY(16) NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  site_id BINARY(16) NOT NULL,
  sequence BIGINT UNSIGNED NOT NULL,
  range_from DATETIME(6) NOT NULL,
  range_to DATETIME(6) NOT NULL,
  payload_sha256 BINARY(32) NOT NULL,
  policy_revision BIGINT UNSIGNED NOT NULL,
  received_at DATETIME(6) NOT NULL,
  UNIQUE(machine_id,assignment_id,site_id,sequence),
  KEY(site_id,range_to),
  FOREIGN KEY(machine_id) REFERENCES machines(id),
  FOREIGN KEY(assignment_id) REFERENCES assignments(id),
  FOREIGN KEY(site_id) REFERENCES cdn_sites(id),
  CHECK(sequence>0 AND policy_revision>0 AND range_to>=range_from)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE cdn_access_logs (
  batch_id BINARY(16) NOT NULL,
  ordinal SMALLINT UNSIGNED NOT NULL,
  request_id BINARY(16) NOT NULL,
  sampled_at DATETIME(6) NOT NULL,
  status SMALLINT UNSIGNED NOT NULL,
  method VARCHAR(16) NOT NULL,
  path VARBINARY(2048) NOT NULL,
  delivered_bytes BIGINT UNSIGNED NOT NULL,
  cache_state VARCHAR(16) NOT NULL,
  duration_ms INT UNSIGNED NOT NULL,
  PRIMARY KEY(batch_id,ordinal),
  UNIQUE(request_id),
  KEY(sampled_at),
  FOREIGN KEY(batch_id) REFERENCES cdn_access_batches(batch_id),
  CHECK(ordinal<512 AND status BETWEEN 100 AND 599
   AND cache_state IN ('HIT','MISS','BYPASS'))
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
