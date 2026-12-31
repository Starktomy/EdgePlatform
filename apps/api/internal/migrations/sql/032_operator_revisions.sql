-- Operator edits are independent from session epochs and worker releases.
ALTER TABLE machines ADD COLUMN metadata_revision BIGINT UNSIGNED NOT NULL DEFAULT 1;
ALTER TABLE proxy_services ADD COLUMN revision BIGINT UNSIGNED NOT NULL DEFAULT 1;
