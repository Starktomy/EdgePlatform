ALTER TABLE proxy_principals
  ADD COLUMN follows_contract BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE proxy_group_rights
  ADD COLUMN follows_contract BOOLEAN NOT NULL DEFAULT FALSE;
