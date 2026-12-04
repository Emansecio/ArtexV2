-- Track operator-approved export of sanitized findings into secrag artex-playbooks.
ALTER TABLE findings
  ADD COLUMN IF NOT EXISTS playbook_doc_id BIGINT,
  ADD COLUMN IF NOT EXISTS playbook_exported_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS playbook_content_hash TEXT NOT NULL DEFAULT '';
