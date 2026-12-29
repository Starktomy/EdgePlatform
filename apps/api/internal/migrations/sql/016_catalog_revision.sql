ALTER TABLE products
  ADD COLUMN catalog_revision BIGINT UNSIGNED NOT NULL DEFAULT 1,
  ADD CHECK(catalog_revision>0);
