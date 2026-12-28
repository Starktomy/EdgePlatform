CREATE TABLE routing_fib_observations (
  id BINARY(16) PRIMARY KEY,
  machine_id BINARY(16) NOT NULL,
  assignment_id BINARY(16) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  sampled_at DATETIME(6) NOT NULL,
  bird_count BIGINT UNSIGNED NOT NULL,
  kernel_count BIGINT UNSIGNED NOT NULL,
  multipath_count BIGINT UNSIGNED NOT NULL,
  UNIQUE(machine_id,sampled_at),
  KEY(machine_id,sampled_at),
  FOREIGN KEY(machine_id) REFERENCES machines(id),
  FOREIGN KEY(assignment_id) REFERENCES assignments(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
