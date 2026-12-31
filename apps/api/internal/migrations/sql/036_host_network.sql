-- Preserve the BGP-only foreign keys on the existing backbone.
-- @model routing ServiceLink 机器之间的独立业务接入隧道
CREATE TABLE routing_service_links (
  id BINARY(16) PRIMARY KEY,
  left_plan BINARY(16) NOT NULL,
  right_plan BINARY(16) NOT NULL,
  mtu INT UNSIGNED NOT NULL,
  key_generation BIGINT UNSIGNED NOT NULL,
  CHECK(left_plan<right_plan AND mtu BETWEEN 1280 AND 9000 AND key_generation>0),
  FOREIGN KEY(left_plan) REFERENCES router_plans(id),
  FOREIGN KEY(right_plan) REFERENCES router_plans(id),
  UNIQUE(left_plan,right_plan),
  UNIQUE(id,left_plan,right_plan)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- @model routing ServiceLinkEnd 业务隧道端点及受限主机路由
CREATE TABLE routing_service_ends (
  id BINARY(16) PRIMARY KEY,
  link_id BINARY(16) NOT NULL,
  plan_id BINARY(16) NOT NULL,
  public_key BINARY(32) NOT NULL,
  endpoint_ip VARBINARY(16) NOT NULL,
  port SMALLINT UNSIGNED NOT NULL,
  tunnel_ip VARBINARY(16) NOT NULL,
  allowed_prefixes JSON NOT NULL,
  left_plan BINARY(16) NOT NULL,
  right_plan BINARY(16) NOT NULL,
  UNIQUE(link_id,plan_id),
  UNIQUE(plan_id,port),
  UNIQUE(plan_id,tunnel_ip),
  CHECK(port>0 AND OCTET_LENGTH(endpoint_ip) IN (4,16) AND OCTET_LENGTH(tunnel_ip) IN (4,16)),
  FOREIGN KEY(link_id,left_plan,right_plan) REFERENCES routing_service_links(id,left_plan,right_plan),
  CHECK(plan_id=left_plan OR plan_id=right_plan)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Serializes changes to overlapping service prefixes even before any host is bound.
-- @model routing NetworkLock 业务地址发布互斥
CREATE TABLE routing_network_locks (
  id BINARY(16) PRIMARY KEY
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
