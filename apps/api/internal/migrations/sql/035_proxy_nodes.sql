-- Keep placements as the only source for listeners, group grants and accounting.
-- A node's stable identity survives a move between machines.
CREATE TABLE proxy_nodes (
  id BINARY(16) PRIMARY KEY,
  endpoint_id BINARY(16) NOT NULL,
  machine_id BINARY(16) NOT NULL,
  name VARCHAR(96) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL DEFAULT 1,
  UNIQUE(endpoint_id,machine_id),
  KEY(machine_id,id),
  FOREIGN KEY(endpoint_id,machine_id) REFERENCES proxy_endpoint_placements(endpoint_id,machine_id),
  CHECK(revision>0)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

INSERT INTO proxy_nodes(id,endpoint_id,machine_id,name)
SELECT UNHEX(LEFT(SHA2(CONCAT('proxy.node.',HEX(p.endpoint_id),HEX(p.machine_id)),256),32)),
 p.endpoint_id,p.machine_id,CONCAT(LEFT(s.name,85),' · ',p.listen_port)
 FROM proxy_endpoint_placements p JOIN proxy_endpoints e ON e.id=p.endpoint_id
 JOIN proxy_services s ON s.id=e.service_id;

-- Aliases inherit the same endpoint and rights. They never allocate listeners.
CREATE TABLE proxy_node_aliases (
  node_id BINARY(16) NOT NULL,
  host VARCHAR(253) NOT NULL,
  port SMALLINT UNSIGNED NOT NULL,
  PRIMARY KEY(node_id,host,port),
  FOREIGN KEY(node_id) REFERENCES proxy_nodes(id),
  CHECK(port>0)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Only in-flight changes live here. Audit and release records remain immutable.
CREATE TABLE proxy_node_migrations (
  node_id BINARY(16) PRIMARY KEY,
  endpoint_id BINARY(16) NOT NULL UNIQUE,
  source_machine_id BINARY(16) NOT NULL,
  target_machine_id BINARY(16) NOT NULL,
  prepared_revision BIGINT UNSIGNED NOT NULL,
  started_at DATETIME(6) NOT NULL,
  switched_at DATETIME(6),
  FOREIGN KEY(node_id) REFERENCES proxy_nodes(id),
  FOREIGN KEY(endpoint_id,source_machine_id) REFERENCES proxy_endpoint_placements(endpoint_id,machine_id),
  FOREIGN KEY(endpoint_id,target_machine_id) REFERENCES proxy_endpoint_placements(endpoint_id,machine_id),
  CHECK(source_machine_id<>target_machine_id AND prepared_revision>0)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
