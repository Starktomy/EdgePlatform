ALTER TABLE renewal_mandates
  ADD COLUMN retry_at DATETIME(6) NULL,
  ADD KEY renewal_due (revoked_at,next_due_at,retry_at);

ALTER TABLE orders
  ADD COLUMN renewal_mandate_id BINARY(16) NULL,
  ADD COLUMN renewal_due_at DATETIME(6) NULL,
  ADD UNIQUE KEY renewal_cycle (renewal_mandate_id,renewal_due_at),
  ADD FOREIGN KEY (renewal_mandate_id) REFERENCES renewal_mandates(id),
  ADD CHECK ((renewal_mandate_id IS NULL) = (renewal_due_at IS NULL));

ALTER TABLE payment_attempts
  ADD COLUMN provider_ref VARBINARY(128) NULL,
  ADD UNIQUE KEY provider_intent (merchant_id,provider_ref);

ALTER TABLE refunds
  ADD COLUMN submitted_at DATETIME(6) NULL;

ALTER TABLE contract_changes
  ADD COLUMN extended_microseconds BIGINT UNSIGNED NULL;
