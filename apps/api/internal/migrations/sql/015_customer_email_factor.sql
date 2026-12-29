ALTER TABLE identity_factors
  ADD COLUMN active_email_identity BINARY(16)
    AS (IF(kind='email' AND disabled_at IS NULL,identity_id,NULL)) PERSISTENT,
  ADD UNIQUE(active_email_identity);
