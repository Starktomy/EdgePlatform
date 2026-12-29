ALTER TABLE identities
  ADD COLUMN display_name VARCHAR(96) NULL,
  ADD COLUMN locale VARCHAR(16) NOT NULL DEFAULT 'zh-CN',
  ADD COLUMN profile_version BIGINT UNSIGNED NOT NULL DEFAULT 1,
  ADD COLUMN suspended_until DATETIME(6) NULL,
  ADD KEY(audience,state,suspended_until,id),
  ADD KEY(audience,id),
  ADD CHECK(suspended_until IS NULL OR (audience='customer' AND state='suspended'));

CREATE TABLE customer_actions (
  id BINARY(16) PRIMARY KEY,
  actor_id BINARY(16) NOT NULL,
  customer_id BINARY(16) NOT NULL,
  client_key VARBINARY(96) NOT NULL,
  request_digest BINARY(32) NOT NULL,
  action VARCHAR(32) NOT NULL,
  reason VARCHAR(256) NOT NULL,
  occurred_at DATETIME(6) NOT NULL,
  suspended_until DATETIME(6) NULL,
  UNIQUE(actor_id,client_key),
  KEY(customer_id,occurred_at,id),
  FOREIGN KEY(actor_id) REFERENCES identities(id),
  FOREIGN KEY(customer_id) REFERENCES identities(id),
  CHECK(action IN ('profile','suspend','resume','revoke_sessions')),
  CHECK(action='profile' OR reason<>''),
  CHECK(action='suspend' OR suspended_until IS NULL)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
