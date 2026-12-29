ALTER TABLE cdn_release_sites ADD COLUMN site_revision BIGINT UNSIGNED NOT NULL DEFAULT 0;

CREATE TABLE cdn_waf_events (
  request_id BINARY(16) NOT NULL,
  priority INT UNSIGNED NOT NULL,
  site_id BINARY(16) NOT NULL,
  policy_id BINARY(16) NOT NULL,
  sampled_at DATETIME(6) NOT NULL,
  decision VARCHAR(16) NOT NULL,
  PRIMARY KEY(request_id,priority),
  KEY(site_id,sampled_at,request_id,priority),
  FOREIGN KEY(request_id) REFERENCES cdn_access_logs(request_id) ON DELETE CASCADE,
  FOREIGN KEY(site_id) REFERENCES cdn_sites(id),
  FOREIGN KEY(policy_id) REFERENCES waf_policies(id),
  CHECK(priority<=1000000 AND decision IN ('observe','block','rate_limit','challenge','cleared','uninspected','reject_body'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
