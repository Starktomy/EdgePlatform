ALTER TABLE cdn_steering_policies
  ADD COLUMN lease_id BINARY(16) NULL,
  ADD COLUMN lease_until DATETIME(6) NULL,
  ADD KEY(lease_until,checked_at,claim_id);

ALTER TABLE cdn_access_batches
  ADD COLUMN summarized BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN archived_at DATETIME(6) NULL,
  ADD COLUMN archive_sha256 BINARY(32) NULL,
  ADD KEY(archived_at,range_to,batch_id),
  ADD KEY(site_id,summarized,range_to);

CREATE TABLE cdn_access_hours (
  site_id BINARY(16) NOT NULL,
  hour_start DATETIME NOT NULL,
  cache_state VARCHAR(16) NOT NULL,
  requests BIGINT UNSIGNED NOT NULL,
  delivered_bytes DECIMAL(38,0) UNSIGNED NOT NULL,
  PRIMARY KEY(site_id,hour_start,cache_state),
  FOREIGN KEY(site_id) REFERENCES cdn_sites(id),
  CHECK(cache_state IN ('HIT','MISS','BYPASS'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE cdn_waf_events
  DROP FOREIGN KEY cdn_waf_events_ibfk_1,
  ADD CONSTRAINT cdn_waf_request_fk FOREIGN KEY(request_id) REFERENCES cdn_access_logs(request_id) ON DELETE RESTRICT;

ALTER TABLE security_reviews
  DROP FOREIGN KEY security_reviews_ibfk_1,
  ADD CONSTRAINT security_review_event_fk FOREIGN KEY(request_id,priority) REFERENCES cdn_waf_events(request_id,priority) ON DELETE RESTRICT;
