CREATE TABLE content_publications (
  sequence_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  entry_id BINARY(16) NOT NULL,
  author_id BINARY(16) NOT NULL,
  recipient_id BINARY(16) NULL,
  client_key VARBINARY(96) NULL,
  request_digest BINARY(32) NULL,
  title VARCHAR(256) NOT NULL,
  body TEXT NOT NULL,
  created_at DATETIME(6) NOT NULL,
  withdrawn_at DATETIME(6) NULL,
  withdrawn_by BINARY(16) NULL,
  UNIQUE(entry_id),
  UNIQUE(author_id,client_key),
  KEY(recipient_id,sequence_id),
  FOREIGN KEY(entry_id) REFERENCES content_entries(id),
  FOREIGN KEY(author_id) REFERENCES identities(id),
  FOREIGN KEY(recipient_id) REFERENCES identities(id),
  FOREIGN KEY(withdrawn_by) REFERENCES identities(id),
  CHECK((withdrawn_at IS NULL)=(withdrawn_by IS NULL)),
  CHECK((client_key IS NULL)=(request_digest IS NULL)),
  CHECK(title<>'' AND body<>'')
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE content_reads (
  entry_id BINARY(16) NOT NULL,
  customer_id BINARY(16) NOT NULL,
  read_at DATETIME(6) NOT NULL,
  PRIMARY KEY(entry_id,customer_id),
  FOREIGN KEY(entry_id) REFERENCES content_publications(entry_id),
  FOREIGN KEY(customer_id) REFERENCES identities(id)
) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
