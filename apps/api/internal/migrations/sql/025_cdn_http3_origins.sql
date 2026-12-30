ALTER TABLE origins
  ADD COLUMN http3 BOOLEAN NOT NULL DEFAULT FALSE,
  ADD CONSTRAINT origins_http3_tls CHECK (http3=0 OR (http3=1 AND scheme='https' AND tls_name IS NOT NULL AND tls_name<>''));
