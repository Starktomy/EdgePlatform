ALTER TABLE proxy_policies
  ADD COLUMN max_devices INT UNSIGNED NOT NULL DEFAULT 0 AFTER max_sessions;
