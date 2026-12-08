-- Read-only local reference directories attached to a task at creation time.
ALTER TABLE tasks
  ADD COLUMN IF NOT EXISTS reference_dirs JSONB NOT NULL DEFAULT '[]'::jsonb;
