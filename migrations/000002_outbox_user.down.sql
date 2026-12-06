DROP INDEX IF EXISTS outbox_user_created_idx;
ALTER TABLE outbox_events DROP COLUMN IF EXISTS user_id;
