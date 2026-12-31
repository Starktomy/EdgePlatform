-- Current, session-bound observations. Never used as permission to modify a host.
CREATE TABLE machine_network_inventory (
  machine_id BINARY(16) PRIMARY KEY,
  session_epoch BIGINT UNSIGNED NOT NULL,
  snapshot JSON NOT NULL,
  received_at DATETIME(6) NOT NULL,
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- For upgraded machines absent rows retain the old role policy and no reservations.
CREATE TABLE machine_resource_policies (
  machine_id BINARY(16) PRIMARY KEY,
  region VARCHAR(96) NOT NULL,
  facility VARCHAR(96) NOT NULL,
  allow_routing BOOLEAN NOT NULL,
  allow_cdn BOOLEAN NOT NULL,
  allow_proxy BOOLEAN NOT NULL,
  capacity_mbps INT UNSIGNED NOT NULL,
  cdn_mbps INT UNSIGNED NOT NULL,
  proxy_mbps INT UNSIGNED NOT NULL,
  CHECK(cdn_mbps + proxy_mbps <= capacity_mbps),
  CHECK((allow_cdn OR cdn_mbps = 0) AND (allow_proxy OR proxy_mbps = 0)),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE listener_claims
  ADD COLUMN plan_revision BIGINT UNSIGNED NOT NULL DEFAULT 0,
  ADD KEY(assignment_id, status, plan_revision);

-- Former drains set every pool flag. Only the internal default pool had no
-- independent operator drain before this migration.
UPDATE pool_members p JOIN machines m ON m.id=p.machine_id
 SET p.drain=FALSE WHERE m.lifecycle='draining' AND p.pool_id=UNHEX('00000000000000000000000000000002');
