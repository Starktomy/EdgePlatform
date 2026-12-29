CREATE TABLE quota_grant_returns (
  grant_id BINARY(16) NOT NULL,
  valid_until_ms BIGINT NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  batch_id BINARY(16) NOT NULL,
  remaining_units BIGINT UNSIGNED NOT NULL,
  settled_at DATETIME(6),
  PRIMARY KEY(grant_id,valid_until_ms),
  KEY(assignment_id,batch_id),
  FOREIGN KEY(grant_id,assignment_id) REFERENCES quota_grants(id,assignment_id),
  FOREIGN KEY(batch_id,assignment_id) REFERENCES usage_batches(id,assignment_id),
  CHECK(valid_until_ms>0 AND remaining_units>0)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE quota_grants
  ADD KEY(period_id,state,assignment_id,entitlement_id);
