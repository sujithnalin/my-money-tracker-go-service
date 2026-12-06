ALTER TABLE outbox_events ADD COLUMN IF NOT EXISTS user_id uuid REFERENCES users(id);
CREATE INDEX IF NOT EXISTS outbox_user_created_idx ON outbox_events(user_id, created_at DESC);
