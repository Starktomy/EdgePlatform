-- Waiting for a signed return from an old machine can temporarily interrupt a
-- subscription. Never stop grant renewals solely because a move was prepared.
ALTER TABLE proxy_node_migrations ADD COLUMN quota_handoff_at DATETIME(6);
