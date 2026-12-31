-- A batch contributes at most one immutable total per scope and metric.
-- The zero scope ID is reserved for platform-wide totals within 'admin'.
CREATE TABLE usage_totals (
  scope_type ENUM('admin','project','site') NOT NULL,
  scope_id BINARY(16) NOT NULL,
  end_ms BIGINT NOT NULL,
  batch_id BINARY(16) NOT NULL,
  metric VARCHAR(32) NOT NULL,
  family VARCHAR(16) AS (SUBSTRING_INDEX(metric,'_',1)) STORED,
  unit_key VARCHAR(96) NOT NULL,
  raw_quantity DECIMAL(38,0) UNSIGNED NOT NULL,
  billed_units DECIMAL(38,0) UNSIGNED NOT NULL,
  PRIMARY KEY(scope_type,scope_id,end_ms,batch_id,metric),
  KEY usage_family(scope_type,scope_id,family,end_ms,batch_id,metric),
  FOREIGN KEY(batch_id) REFERENCES usage_batches(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

INSERT INTO usage_totals(scope_type,scope_id,end_ms,batch_id,metric,unit_key,raw_quantity,billed_units)
SELECT s.kind,CASE s.kind WHEN 'admin' THEN UNHEX(REPEAT('00',16))
 WHEN 'project' THEN ul.project_id ELSE ul.resource_id END AS target,
 b.end_ms,ul.batch_id,ul.metric,p.unit_key,SUM(ul.raw_quantity),SUM(ul.billed_units)
FROM usage_lines ul JOIN usage_batches b ON b.id=ul.batch_id
JOIN quota_periods qp ON qp.id=ul.period_id JOIN quota_pools p ON p.id=qp.pool_id
CROSS JOIN (SELECT 'admin' AS kind UNION ALL SELECT 'project' UNION ALL SELECT 'site') s
WHERE s.kind<>'site' OR LEFT(ul.metric,4)='cdn_'
GROUP BY s.kind,target,b.end_ms,ul.batch_id,ul.metric,p.unit_key;

-- Keep a record of exactly which credentials and endpoints a machine could
-- have obtained until the signed authorization can no longer be accepted.
CREATE TABLE proxy_release_bindings (
  assignment_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  principal_id BINARY(16) NOT NULL,
  credential_id BINARY(16) NOT NULL,
  generation BIGINT UNSIGNED NOT NULL,
  endpoint_id BINARY(16) NOT NULL,
  grant_id BINARY(16) NOT NULL,
  valid_until DATETIME(6) NOT NULL,
  PRIMARY KEY(assignment_id,revision,principal_id,endpoint_id),
  KEY binding_expiry(assignment_id,valid_until,credential_id,generation),
  FOREIGN KEY(principal_id,credential_id,generation) REFERENCES credential_versions(principal_id,credential_id,generation),
  FOREIGN KEY(grant_id,assignment_id) REFERENCES quota_grants(id,assignment_id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE singbox_releases
  ADD COLUMN bindings_indexed BOOLEAN NOT NULL DEFAULT FALSE,
  ADD KEY legacy_release(machine_id,bindings_indexed,expires_at);
