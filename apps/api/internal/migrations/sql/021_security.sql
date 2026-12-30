CREATE TABLE security_revision (
  singleton TINYINT UNSIGNED PRIMARY KEY,
  revision BIGINT UNSIGNED NOT NULL,
  CHECK(singleton=1 AND revision>0)
) ENGINE=InnoDB;

INSERT INTO security_revision(singleton,revision) VALUES(1,1);

CREATE TABLE security_rules (
  id BINARY(16) PRIMARY KEY,
  revision BIGINT UNSIGNED NOT NULL UNIQUE,
  definition JSON NOT NULL,
  actor_id BINARY(16) NOT NULL,
  reason VARCHAR(256) NOT NULL,
  expires_unix BIGINT NOT NULL,
  revoked_revision BIGINT UNSIGNED NULL,
  KEY(expires_unix)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE security_targets (
  machine_id BINARY(16) NOT NULL,
  rule_id BINARY(16) NOT NULL,
  PRIMARY KEY(machine_id,rule_id),
  FOREIGN KEY(machine_id) REFERENCES machines(id),
  FOREIGN KEY(rule_id) REFERENCES security_rules(id)
) ENGINE=InnoDB;

CREATE TABLE security_receipts (
  machine_id BINARY(16) PRIMARY KEY,
  report JSON NOT NULL,
  seen_unix BIGINT NOT NULL,
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) ENGINE=InnoDB;

CREATE TABLE security_events (
  machine_id BINARY(16) NOT NULL,
  event_id BINARY(16) NOT NULL,
  sampled_unix BIGINT NOT NULL,
  kind VARCHAR(24) NOT NULL,
  source_network VARCHAR(64) NOT NULL,
  occurrences INT UNSIGNED NOT NULL,
  action VARCHAR(16) NOT NULL,
  until_unix BIGINT NOT NULL,
  digest BINARY(32) NOT NULL,
  PRIMARY KEY(machine_id,event_id),
  KEY(sampled_unix),
  FOREIGN KEY(machine_id) REFERENCES machines(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE security_reviews (
  request_id BINARY(16) NOT NULL,
  priority INT UNSIGNED NOT NULL,
  actor_id BINARY(16) NOT NULL,
  reason VARCHAR(256) NOT NULL,
  recorded_at DATETIME(6) NOT NULL,
  PRIMARY KEY(request_id,priority),
  FOREIGN KEY(request_id,priority) REFERENCES cdn_waf_events(request_id,priority) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
