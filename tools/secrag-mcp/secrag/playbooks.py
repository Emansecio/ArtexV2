"""Fail-closed validation and ingestion of operator-exported sanitized playbooks."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Optional

from .chunker import chunk_markdown, strip_frontmatter
from .retriever import VALID_CATEGORIES
from .storage import KnowledgeStore, extract_cves, sha256_text

PLAYBOOK_SOURCE = "artex-playbooks"


class PlaybookValidationError(ValueError):
    """Raised when a playbook fails sanitization/opsec checks."""


_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+(?!<redacted>)[A-Za-z0-9._~+/=-]{8,}")),
    ("auth_header", re.compile(r"(?im)^[\s>*-]*(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*(?!<redacted>\s*$)(?!bearer\s+<redacted>\s*$).+$")),
    ("inline_auth_header_dq", re.compile(r"(?i)(?:(?:-H|--header)(?:\s*|=\s*)\"(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*|(?:-b|--cookie)(?:\s+|=)\")(?!<redacted>\"|bearer\s+<redacted>\")[^\"\r\n]+\"")),
    ("inline_auth_header_sq", re.compile(r"(?i)(?:(?:-H|--header)(?:\s*|=\s*)'(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*|(?:-b|--cookie)(?:\s+|=)')(?!<redacted>'|bearer\s+<redacted>')[^'\r\n]+'")),
    ("inline_auth_header_uq", re.compile(r"(?i)(?:(?:-H|--header)(?:\s*|=\s*)(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*|(?:-b|--cookie)(?:\s+|=))(?!<redacted>(?:\s|$)|bearer\s+<redacted>(?:\s|$))[^\s'\"\r\n]+")),
    ("kv_secret_dq", re.compile(r"(?i)['\"`]?(?:password|passwd|client_secret|api_key|access_token|refresh_token|session_token|secret_key)['\"`]?[ \t]*[:=][ \t]*\"(?!<redacted>\")[^\"\r\n]{6,}\"")),
    ("kv_secret_sq", re.compile(r"(?i)['\"`]?(?:password|passwd|client_secret|api_key|access_token|refresh_token|session_token|secret_key)['\"`]?[ \t]*[:=][ \t]*'(?!<redacted>')[^'\r\n]{6,}'")),
    ("kv_secret_bq", re.compile(r"(?i)['\"`]?(?:password|passwd|client_secret|api_key|access_token|refresh_token|session_token|secret_key)['\"`]?[ \t]*[:=][ \t]*`(?!<redacted>`)[^`\r\n]{6,}`")),
    ("kv_secret_uq", re.compile(r"(?i)['\"`]?(?:password|passwd|client_secret|api_key|access_token|refresh_token|session_token|secret_key)['\"`]?[ \t]*[:=][ \t]*(?!<redacted>(?:[.,;\])}]*(?:[\s'\"`\r\n]|$)))[^\s'\"`\r\n]{6,}")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("provider_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)

_IPV6_CANDIDATE_RE = re.compile(r"(?<![0-9A-Za-z:])([0-9A-Fa-f:.]{2,45})(?![0-9A-Za-z:])")


def _contains_ipv6(text: str) -> bool:
    for m in _IPV6_CANDIDATE_RE.finditer(text):
        tok = m.group(1).rstrip(".")
        if tok.count(":") < 2:
            continue
        if "::" in tok and not any(ch.isdigit() for ch in tok):
            continue
        try:
            ipaddress.IPv6Address(tok)
            return True
        except ValueError:
            continue
    return False


def _validate_no_secrets(text: str) -> None:
    if not text:
        return
    for label, pat in _SECRET_PATTERNS:
        if pat.search(text):
            raise PlaybookValidationError(f"unsanitized {label} detected in playbook")
    if _contains_ipv6(text):
        raise PlaybookValidationError("unsanitized ipv6 detected in playbook")


def validate_sanitized_playbook(text: str) -> None:
    """Fail closed if any residual secret, IPv4/IPv6, or email appears in playbook text."""
    body = (text or "").strip()
    if len(body) < 40:
        raise PlaybookValidationError("playbook content is too short (< 40 chars)")
    _validate_no_secrets(body)


def _safe_rel_path(rel_path: str, fallback_name: str) -> str:
    raw = (rel_path or "").strip() or fallback_name
    clean = re.sub(r"[^A-Za-z0-9._-]+", "-", Path(raw).name).strip("-.")
    if not clean:
        clean = "playbook.md"
    if not clean.lower().endswith(".md"):
        clean += ".md"
    return clean


def ingest_playbook_file(
    store: KnowledgeStore,
    path: Path,
    *,
    title: str = "",
    category: str = "writeups",
    tags: Optional[list[str]] = None,
    rel_path: str = "",
) -> dict:
    """Validate and upsert a sanitized Markdown playbook into source='artex-playbooks'."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"playbook file not found: {p}")

    raw_text = p.read_text(encoding="utf-8", errors="replace")
    meta, body = strip_frontmatter(raw_text)
    body = body.strip()
    validate_sanitized_playbook(raw_text)
    validate_sanitized_playbook(body)

    resolved_title = (title or "").strip() or str(meta.get("title") or "").strip()
    if not resolved_title:
        for line in body.splitlines():
            s = line.strip()
            if s.startswith("#"):
                resolved_title = s.lstrip("#").strip()
                break
    if not resolved_title:
        resolved_title = p.stem.replace("-", " ").replace("_", " ").strip() or "Artex Playbook"

    cat = (category or "").strip().lower() or str(meta.get("category") or "").strip().lower() or "writeups"
    if cat not in VALID_CATEGORIES:
        cat = "writeups"

    tag_list: list[str] = ["playbook", "artex"]
    raw_tag_parts: list[str] = []
    if isinstance(meta.get("tags"), list):
        raw_tag_parts.extend(str(t).strip() for t in meta["tags"] if str(t).strip())
        tag_list.extend(str(t).strip().lower() for t in meta["tags"] if str(t).strip())
    if tags:
        raw_tag_parts.extend(t.strip() for t in tags if t and t.strip())
        tag_list.extend(t.strip().lower() for t in tags if t and t.strip())
    tag_list = list(dict.fromkeys(tag_list))
    _validate_no_secrets(resolved_title)
    _validate_no_secrets(" ".join(raw_tag_parts))

    safe_rel = _safe_rel_path(rel_path, p.name)
    sections = chunk_markdown(body, doc_title=resolved_title, root_breadcrumb=resolved_title, min_section_chars=20)
    if not sections:
        sections = [(resolved_title, resolved_title, body, [body])]

    meta_hash = sha256_text(f"playbook:v1\0{resolved_title}\0{cat}\0{' '.join(tag_list)}\0{body}")
    doc_id, new_chunks, _ = store.upsert_document(
        source=PLAYBOOK_SOURCE,
        category=cat,
        rel_path=safe_rel,
        title=resolved_title,
        url="",
        tags=tag_list,
        cves=extract_cves(body),
        full_text=body,
        sections_with_chunks=sections,
        content_hash=meta_hash,
        embed_chunks=True,
    )
    store.conn.commit()
    store.update_ingestion_state(PLAYBOOK_SOURCE, 3, "done")
    chunk_count = len(new_chunks)
    if chunk_count == 0:
        row = store.conn.execute("SELECT COUNT(*) FROM chunks WHERE doc_id = ?", (doc_id,)).fetchone()
        chunk_count = int(row[0]) if row else 0
    return {
        "doc_id": doc_id,
        "title": resolved_title,
        "category": cat,
        "rel_path": safe_rel,
        "chunks": chunk_count,
        "unchanged": len(new_chunks) == 0,
    }


def delete_playbook(store: KnowledgeStore, rel_path: str) -> dict:
    """Remove a playbook from source='artex-playbooks' and queue any embedded vectors for removal."""
    if store.read_only:
        raise RuntimeError("delete_playbook requires a writable KnowledgeStore")
    safe_rel = _safe_rel_path(rel_path, rel_path or "playbook.md")
    row = store.conn.execute(
        "SELECT id FROM documents WHERE source = ? AND rel_path = ?",
        (PLAYBOOK_SOURCE, safe_rel),
    ).fetchone()
    if row is None:
        return {"deleted": False, "doc_id": None, "rel_path": safe_rel, "removed_vectors": 0}
    doc_id = int(row["id"])
    vec_rows = store.conn.execute(
        "SELECT id FROM chunks WHERE doc_id = ? AND embedded = 1",
        (doc_id,),
    ).fetchall()
    vec_ids = [(int(r["id"]),) for r in vec_rows]
    if not store.conn.in_transaction:
        store.conn.execute("BEGIN")
    if vec_ids:
        store.conn.executemany(
            "INSERT OR IGNORE INTO deleted_vectors(chunk_id) VALUES (?)",
            vec_ids,
        )
    store.conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
    store.conn.commit()
    store.update_ingestion_state(PLAYBOOK_SOURCE, 3, "done")
    return {
        "deleted": True,
        "doc_id": doc_id,
        "rel_path": safe_rel,
        "removed_vectors": len(vec_ids),
    }


def list_playbooks(store: KnowledgeStore) -> list[dict]:
    """List indexed operator playbooks in source='artex-playbooks'."""
    rows = store.conn.execute(
        """
        SELECT d.id, d.rel_path, d.title, d.category, d.tags, d.updated_at,
               (SELECT COUNT(*) FROM chunks c WHERE c.doc_id = d.id) AS chunk_count
        FROM documents d
        WHERE d.source = ?
        ORDER BY d.updated_at DESC, d.id DESC
        """,
        (PLAYBOOK_SOURCE,),
    ).fetchall()
    return [
        {
            "doc_id": int(r["id"]),
            "rel_path": str(r["rel_path"]),
            "title": str(r["title"]),
            "category": str(r["category"]),
            "tags": [t for t in str(r["tags"] or "").split() if t],
            "updated_at": int(r["updated_at"]),
            "chunks": int(r["chunk_count"]),
        }
        for r in rows
    ]
