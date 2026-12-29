ALTER TABLE egress_pools
  ADD COLUMN managed BOOLEAN NOT NULL DEFAULT FALSE,
  ADD CHECK(managed=FALSE OR exclusive_ip=FALSE);

ALTER TABLE egress_addresses
  ADD KEY(pool_id,machine_id,state);

CREATE TABLE proxy_egress_selections (
  machine_id BINARY(16) PRIMARY KEY,
  pool_id BINARY(16) NULL,
  revision BIGINT UNSIGNED NOT NULL,
  updated_at DATETIME(6) NOT NULL,
  FOREIGN KEY(machine_id) REFERENCES machines(id),
  FOREIGN KEY(pool_id) REFERENCES egress_pools(id),
  CHECK(revision>0)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
