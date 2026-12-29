CREATE TABLE auth_request_budgets (
  bucket BINARY(32) PRIMARY KEY,
  attempts SMALLINT UNSIGNED NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  KEY(expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
