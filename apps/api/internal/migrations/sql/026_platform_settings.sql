CREATE TABLE platform_settings (
  id BINARY(16) PRIMARY KEY,
  setting_key VARCHAR(96) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL,
  ciphertext VARBINARY(8192) NOT NULL,
  updated_by BINARY(16) NOT NULL,
  updated_at DATETIME(6) NOT NULL,
  UNIQUE(setting_key)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
