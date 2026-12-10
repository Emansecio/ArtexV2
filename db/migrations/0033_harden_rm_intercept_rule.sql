-- Harden the built-in rm -rf rule against split flags (rm -r -f, rm -f -R,
-- rm --force -r) and add built-in deny rules for find -delete and Python/Perl
-- rmtree one-liners (GHSA-2crf-g8wh-8794).

UPDATE intercept_rules
SET pattern = $pat$(?i)\brm\b[^|\n&;]{0,200}(?:[\s"']-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*\b|[\s"']--(?:recursive|no-preserve-root)\b|[\s"']-[a-z]*r[a-z]*\b[^|\n&;]{0,200}(?:[\s"']-[a-z]*f[a-z]*\b|[\s"']--force\b)|(?:[\s"']-[a-z]*f[a-z]*\b|[\s"']--force\b)[^|\n&;]{0,200}[\s"']-[a-z]*r[a-z]*\b)$pat$
WHERE name = '[built-in] Recursive force delete rm -rf'
  AND pattern = $legacy$(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)$legacy$;

INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT
    '[built-in] Recursive delete via find -delete',
    true,
    100,
    'tool_input',
    'regex',
    $pat$(?i)\bfind\b[^|\n&;]{0,300}[\s"']-delete\b$pat$,
    'deny',
    'Recursive delete via find -delete is forbidden; it can permanently destroy files or system directories',
    false,
    60,
    'deny'
WHERE NOT EXISTS (
    SELECT 1 FROM intercept_rules WHERE name = '[built-in] Recursive delete via find -delete'
);

INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT
    '[built-in] Recursive delete via Python/Perl rmtree',
    true,
    100,
    'tool_input',
    'regex',
    $pat$(?i)(?:\bshutil\s*\.\s*rmtree\b|\bfrom\s+shutil\s+import\b[^|\n&;]{0,120}\brmtree\b|\bperl\b[^|\n&;]{0,240}\b(?:rmtree|remove_tree)\b)$pat$,
    'deny',
    'Recursive delete via Python shutil.rmtree or Perl rmtree is forbidden',
    false,
    60,
    'deny'
WHERE NOT EXISTS (
    SELECT 1 FROM intercept_rules WHERE name = '[built-in] Recursive delete via Python/Perl rmtree'
);
