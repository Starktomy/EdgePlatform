ALTER TABLE cdn_steering_policies
  ADD COLUMN geo_rules JSON NULL AFTER ttl_seconds,
  ADD COLUMN managed_rules JSON NULL AFTER geo_rules,
  ADD COLUMN config_version BIGINT UNSIGNED NOT NULL DEFAULT 1 AFTER managed_rules;
