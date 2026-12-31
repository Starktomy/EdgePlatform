-- Empty forward releases legitimately have zero binding rows. Only releases
-- issued before indexing was recorded need a one-time refresh on reconnect.
ALTER TABLE forward_releases
 ADD COLUMN bindings_indexed BOOLEAN NOT NULL DEFAULT FALSE;
