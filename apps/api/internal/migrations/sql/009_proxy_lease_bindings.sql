ALTER TABLE connection_leases
  ADD COLUMN binding_digest BINARY(32) NULL AFTER assignment_id,
  ADD KEY(principal_id, source_digest, expires_at);

CREATE TABLE proxy_lease_bindings (
  assignment_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  binding_digest BINARY(32) NOT NULL,
  principal_id BINARY(16) NOT NULL,
  endpoint_id BINARY(16) NOT NULL,
  generation BIGINT UNSIGNED NOT NULL,
  policy_id BINARY(16) NOT NULL,
  grant_id BINARY(16) NOT NULL,
  valid_until DATETIME(6) NOT NULL,
  PRIMARY KEY(assignment_id, revision, binding_digest),
  FOREIGN KEY(assignment_id) REFERENCES assignments(id),
  FOREIGN KEY(principal_id) REFERENCES proxy_principals(id),
  FOREIGN KEY(grant_id,assignment_id) REFERENCES quota_grants(id,assignment_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
