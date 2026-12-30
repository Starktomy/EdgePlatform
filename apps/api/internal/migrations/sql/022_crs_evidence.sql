ALTER TABLE cdn_waf_events
  ADD COLUMN crs_phase TINYINT UNSIGNED NOT NULL DEFAULT 0,
  ADD COLUMN crs_rule_ids JSON NULL,
  ADD KEY waf_evidence_window(sampled_at,request_id,priority),
  ADD CHECK(crs_phase BETWEEN 0 AND 4);
