-- Structured engagement charter extracted at round 0 (program, authorization
-- basis, scope, testing bounds, objectives) for clean, stable prompt framing.
ALTER TABLE tasks
  ADD COLUMN IF NOT EXISTS engagement_charter JSONB NOT NULL DEFAULT '{}'::jsonb;
