"""SQLite (WAL + FTS5 BM25 + CVE index) and USearch HNSW (f16 mmap) storage layer."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import threading
import time
import weakref
import zlib
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

import numpy as np
from usearch.index import Index

from . import EMBED_DIM
from .versions import (
    ecosystem_query_values,
    extract_package_artifact,
    normalize_ecosystem,
    normalize_package,
    parse_ghsa_affected_markdown,
    version_in_range,
)

DEFAULT_DATA_DIR = Path(__file__).resolve().parents[3] / "data" / "secrag"

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CVE_PARSE_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:CVE[-_\s]+)?(\d{4})[-_\s]+(\d{4,7})\b", re.IGNORECASE)
_ADVISORY_YEAR_RE = re.compile(r"\b(?:CVE|GHSA|OSV|PYSEC|GO|RUSTSEC)-(20\d{2}|199\d)-", re.IGNORECASE)
GHSA_RE = re.compile(r"\bGHSA-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}\b", re.IGNORECASE)
OSV_ID_RE = re.compile(
    r"\b(?:OSV-\d{4}-\d{3,7}|PYSEC-\d{4}-\d{3,7}|GO-\d{4}-\d{3,7}|RUSTSEC-\d{4}-\d{3,7}|DRUPAL(?:-[A-Z0-9]+)+-\d{4}-\d{2,7})\b",
    re.IGNORECASE,
)
MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
TOKEN_RE = re.compile(r"[A-Za-z0-9_\-][A-Za-z0-9_\-./:+]*")

# Subsets with <= this many embedded chunks use exact SIMD matmul (100% recall in ~15-60 ms)
# instead of approximate global HNSW over-fetching. 55,000 covers 'writeups' (~49k),
# 'cloud' (~28k), and 'web' (~28k) — the three core pentest & bug-bounty domains.
EXACT_SUBSET_THRESHOLD = 55_000
FTS_SELECTIVE_DF_CAP = 25_000
DEFAULT_FTS_TOKENIZE = "porter unicode61 tokenchars '-_'"
_TOKENIZE_CLAUSE_RE = re.compile(r"tokenize\s*=\s*'((?:''|[^'])*)'", re.IGNORECASE)
_STEM_CACHE_MAX = 4096
_ZLIB_MAGIC = b"\x00Z1"


def _compress_text(text: str) -> str | bytes:
    """Losslessly zlib-compress text when >= 64 bytes and compression saves bytes."""
    if not text:
        return ""
    raw = text.encode("utf-8")
    if len(raw) >= 64:
        comp = zlib.compress(raw, 6)
        if len(comp) + len(_ZLIB_MAGIC) < len(raw):
            return _ZLIB_MAGIC + comp
    return text


def _decompress_text(val: object) -> str:
    """Decode plain text or _ZLIB_MAGIC-prefixed zlib blob back to str."""
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    if isinstance(val, (bytes, bytearray, memoryview)):
        raw = bytes(val)
        if raw.startswith(_ZLIB_MAGIC):
            return zlib.decompress(raw[len(_ZLIB_MAGIC) :]).decode("utf-8")
        return raw.decode("utf-8", errors="replace")
    return str(val)

STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "como", "da", "das", "de",
    "do", "dos", "e", "em", "for", "from", "how", "in", "is", "it", "na", "nas",
    "no", "nos", "o", "os", "of", "on", "or", "para", "por", "que", "se", "the",
    "to", "um", "uma", "using", "via", "what", "when", "where", "which", "with",
}


@dataclass
class ChunkRecord:
    chunk_id: int
    doc_id: int
    section_id: int
    source: str
    category: str
    title: str
    breadcrumb: str
    tags: str
    cves: str
    content: str


@dataclass
class ChunkMeta:
    chunk_id: int
    doc_id: int
    section_id: int
    source: str
    category: str


CacheSignature = tuple[int, int, int, int, int, int]


@dataclass
class _MetaCache:
    sig: CacheSignature
    max_id: int
    cat_to_id: dict[str, int]
    src_to_id: dict[str, int]
    cat_arr: np.ndarray  # uint16[max_id + 1]
    src_arr: np.ndarray  # uint16[max_id + 1]
    cat_embed_ids: dict[str, np.ndarray]  # only populated for small categories
    src_embed_ids: dict[str, np.ndarray]  # only populated for small sources


def _reap_ro_conn(
    conn: sqlite3.Connection,
    store_ref: weakref.ReferenceType["KnowledgeStore"],
) -> None:
    store = store_ref()
    if store is not None:
        with store._conn_lock:
            store._ro_conns.discard(conn)
    try:
        conn.close()
    except Exception:
        pass


def resolve_data_dir(data_dir: Optional[str | Path] = None) -> Path:
    if data_dir:
        return Path(data_dir).expanduser().resolve()
    env_dir = os.environ.get("SECRAG_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return DEFAULT_DATA_DIR


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def extract_cves(text: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for m in CVE_RE.findall(text):
        norm = m.upper()
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def extract_ghsa_ids(text: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for m in GHSA_RE.findall(text or ""):
        norm = m.upper()
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def extract_osv_ids(text: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for m in OSV_ID_RE.findall(text or ""):
        norm = m.upper()
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def extract_mitre_ids(text: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for m in MITRE_RE.findall(text):
        if m not in seen:
            seen.add(m)
            out.append(m)
    return out


def extract_fts5_tokens(query: str) -> list[str]:
    """Extract deduplicated technical tokens safe for FTS5 quoting."""
    raw_tokens = [t.strip(".:/") for t in TOKEN_RE.findall(query)]
    raw_tokens = [t for t in raw_tokens if t and any(ch.isalnum() for ch in t)]
    tokens: list[str] = []
    seen: set[str] = set()
    for tok in raw_tokens:
        low = tok.lower()
        if len(tok) < 2 and not tok.isdigit():
            continue
        if low in STOPWORDS and len(raw_tokens) > 2:
            continue
        if low not in seen:
            seen.add(low)
            tokens.append(tok)
    if not tokens:
        tokens = [t for t in raw_tokens if t]
    return tokens[:12]


def _quote_fts_token(tok: str) -> str:
    return '"' + tok.replace('"', '""') + '"'


# High-signal offensive security acronym/synonym pairs used for Stage 1a BM25
# recall expansion when exact AND yields too few matches.
SECURITY_SYNONYMS: dict[str, tuple[str, ...]] = {
    "bola": ("idor", "object", "authorization"),
    "idor": ("bola", "authorization"),
    "ato": ("account", "takeover"),
    "wcd": ("cache", "deception"),
    "wcp": ("cache", "poisoning"),
    "ssti": ("template", "injection"),
    "ssrf": ("request", "forgery", "metadata"),
    "xxe": ("xml", "external", "entity"),
    "sqli": ("sql", "injection"),
    "rce": ("remote", "code", "execution"),
    "lfi": ("path", "traversal", "inclusion"),
    "csrf": ("request", "forgery"),
    "cswsh": ("websocket", "hijacking"),
    "toctou": ("race", "condition"),
    "desync": ("request", "smuggling"),
    "adcs": ("certificate", "esc1", "esc8"),
    "imds": ("metadata", "169.254.169.254"),
    "imdsv2": ("metadata", "hop-limit"),
    "jwt": ("json", "web", "token"),
    "k8s": ("kubernetes", "rbac"),
    "privesc": ("privilege", "escalation"),
    "oauth": ("redirect_uri", "authorization"),
    "oidc": ("openid", "oauth", "redirect_uri"),
    "openid": ("oidc", "oauth", "return_to"),
    "pkce": ("oauth", "code_verifier", "state"),
    "saml": ("assertion", "signature"),
    "cpdos": ("cache", "poisoning", "dos"),
    "mxss": ("mutation", "xss", "dompurify"),
    "deeplink": ("universal", "link", "webview", "intent"),
    "cl.te": ("request", "smuggling", "desync"),
    "te.cl": ("request", "smuggling", "desync"),
}


def expand_fts5_synonyms(tokens: list[str], max_extra: int = 4) -> list[str]:
    """Return supplementary canonical security terms for BM25 recall expansion."""
    seen = {t.lower() for t in tokens}
    extra: list[str] = []
    for tok in tokens:
        for syn in SECURITY_SYNONYMS.get(tok.lower(), ()):
            if syn not in seen:
                seen.add(syn)
                extra.append(syn)
                if len(extra) >= max_extra:
                    return extra
    return extra
def build_fts5_queries(query: str) -> tuple[str, str]:
    """Return (strict_and_query, relaxed_or_query) safely quoted for FTS5."""
    tokens = extract_fts5_tokens(query)
    if not tokens:
        return "", ""
    quoted = [_quote_fts_token(t) for t in tokens]
    return " AND ".join(quoted), " OR ".join(quoted)


class KnowledgeStore:
    """Thread-safe SQLite (WAL + FTS5) + USearch HNSW (f16 mmap) storage."""

    def __init__(self, data_dir: Optional[str | Path] = None, read_only: bool = False):
        self.data_dir = resolve_data_dir(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "kb.sqlite"
        self.vec_path = self.data_dir / "kb.usearch"
        self.read_only = read_only and self.db_path.exists()

        self._tls = threading.local()
        self._conn_lock = threading.Lock()
        self._ro_conns: set[sqlite3.Connection] = set()
        self._write_conn: Optional[sqlite3.Connection] = None

        if not self.read_only:
            self._write_conn = self._open_connection(read_only=False)
            self._init_schema()

        self._vec_lock = threading.RLock()
        self._vec_index: Optional[Index] = None
        self._vec_mtime: float = 0.0
        self._vec_key: tuple[int, int, int] = (0, 0, 0)
        self._meta_cache: Optional[_MetaCache] = None
        self._stats_cache_key: Optional[CacheSignature] = None
        self._stats_cache: Optional[dict] = None
        self._has_vocab: Optional[bool] = None
        self._vocab_missing_sig: Optional[CacheSignature] = None
        self._stem_lock = threading.Lock()
        self._stem_conn: Optional[sqlite3.Connection] = None
        self._stem_conn_spec: Optional[str] = None
        self._stem_spec: Optional[str] = None
        self._stem_spec_sig: Optional[CacheSignature] = None
        self._stem_cache: OrderedDict[tuple[str, str], tuple[str, ...]] = OrderedDict()

    def _open_connection(self, read_only: bool) -> sqlite3.Connection:
        uri = f"file:{self.db_path}" + ("?mode=ro" if read_only else "")
        conn = sqlite3.connect(
            uri,
            uri=True,
            timeout=30.0,
            check_same_thread=not read_only,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 15000")
        if not read_only:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA temp_store = MEMORY")
        if read_only:
            conn.execute("PRAGMA cache_size = -16384")
            conn.execute("PRAGMA mmap_size = 536870912")
        else:
            conn.execute("PRAGMA cache_size = -65536")
            conn.execute("PRAGMA mmap_size = 268435456")
        if read_only:
            with self._conn_lock:
                self._ro_conns.add(conn)
            try:
                weakref.finalize(threading.current_thread(), _reap_ro_conn, conn, weakref.ref(self))
            except TypeError:
                pass
        return conn

    @property
    def conn(self) -> sqlite3.Connection:
        if not self.read_only and self._write_conn is not None:
            return self._write_conn
        c = getattr(self._tls, "conn", None)
        if c is None:
            c = self._open_connection(read_only=True)
            self._tls.conn = c
        return c

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                category TEXT NOT NULL,
                rel_path TEXT NOT NULL,
                title TEXT NOT NULL,
                url TEXT NOT NULL DEFAULT '',
                tags TEXT NOT NULL DEFAULT '',
                cves TEXT NOT NULL DEFAULT '',
                content_hash TEXT NOT NULL,
                full_text TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                UNIQUE(source, rel_path)
            );

            CREATE INDEX IF NOT EXISTS idx_documents_category ON documents(category);

            CREATE TABLE IF NOT EXISTS sections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
                section_idx INTEGER NOT NULL,
                heading TEXT NOT NULL,
                breadcrumb TEXT NOT NULL,
                content TEXT NOT NULL,
                char_len INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_sections_doc ON sections(doc_id, section_idx);

            CREATE TABLE IF NOT EXISTS chunks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
                section_id INTEGER NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
                source TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                breadcrumb TEXT NOT NULL,
                tags TEXT NOT NULL DEFAULT '',
                cves TEXT NOT NULL DEFAULT '',
                content TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                embedded INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_chunks_doc ON chunks(doc_id);
            CREATE INDEX IF NOT EXISTS idx_chunks_section ON chunks(section_id);
            CREATE INDEX IF NOT EXISTS idx_chunks_source ON chunks(source);
            CREATE INDEX IF NOT EXISTS idx_chunks_category ON chunks(category);
            CREATE INDEX IF NOT EXISTS idx_chunks_embedded ON chunks(embedded) WHERE embedded = 0;
            CREATE INDEX IF NOT EXISTS idx_chunks_meta_embedded ON chunks(category, source, id) WHERE embedded = 1;

            CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
                title,
                breadcrumb,
                tags,
                cves,
                content,
                content='',
                contentless_delete=1,
                tokenize='porter unicode61 tokenchars ''-_'''
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts_vocab USING fts5vocab(chunks_fts, row);

            CREATE TABLE IF NOT EXISTS cve_index (
                cve_id TEXT NOT NULL,
                doc_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
                source TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT '',
                is_kev INTEGER NOT NULL DEFAULT 0,
                summary TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (cve_id, doc_id)
            ) WITHOUT ROWID;

            CREATE INDEX IF NOT EXISTS idx_cve_doc ON cve_index(doc_id);

            CREATE TABLE IF NOT EXISTS deleted_vectors (
                chunk_id INTEGER PRIMARY KEY
            );

            CREATE TABLE IF NOT EXISTS advisory_packages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
                advisory_id TEXT NOT NULL,
                cve_id TEXT NOT NULL DEFAULT '',
                ecosystem TEXT NOT NULL DEFAULT '',
                package_name TEXT NOT NULL,
                package_norm TEXT NOT NULL,
                artifact_norm TEXT NOT NULL DEFAULT '',
                introduced TEXT NOT NULL DEFAULT '',
                fixed TEXT NOT NULL DEFAULT '',
                last_affected TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT '',
                summary TEXT NOT NULL DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_adv_pkg_norm ON advisory_packages(package_norm, ecosystem);
            CREATE INDEX IF NOT EXISTS idx_adv_pkg_doc ON advisory_packages(doc_id);

            CREATE TABLE IF NOT EXISTS cve_epss (
                cve_id TEXT PRIMARY KEY,
                epss REAL NOT NULL,
                percentile REAL NOT NULL,
                model_version TEXT NOT NULL DEFAULT '',
                epss_date TEXT NOT NULL DEFAULT ''
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS ingestion_state (
                source TEXT PRIMARY KEY,
                phase INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'pending',
                doc_count INTEGER NOT NULL DEFAULT 0,
                chunk_count INTEGER NOT NULL DEFAULT 0,
                revision TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL DEFAULT 0,
                error TEXT NOT NULL DEFAULT ''
            );
            """
        )
        # Lazy ALTER TABLE for existing DBs lacking sections.char_len.
        sec_cols = {
            str(r["name"])
            for r in self.conn.execute("PRAGMA table_info(sections)").fetchall()
        }
        if "char_len" not in sec_cols:
            self.conn.execute("ALTER TABLE sections ADD COLUMN char_len INTEGER NOT NULL DEFAULT 0")
        self._has_sec_char_len_cached = True
        self._ensure_advisory_artifact_column_and_index()

        # Drop legacy SQL triggers; chunks_fts is maintained directly in Python.
        for trig_name in ("chunks_ai", "chunks_ad", "chunks_au"):
            self.conn.execute(f"DROP TRIGGER IF EXISTS {trig_name}")

        # Migrate existing DBs using legacy tokenizer ('-_.:/') or external-content FTS5 to contentless_delete=1.
        fts_row = self.conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'chunks_fts'"
        ).fetchone()
        fts_sql = (fts_row["sql"] or "") if fts_row is not None else ""
        if fts_row is not None and (
            "-_.:/" in fts_sql or "contentless_delete=1" not in fts_sql.lower()
        ):
            self.conn.commit()
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute("DROP TABLE IF EXISTS chunks_fts_vocab")
                self.conn.execute("DROP TABLE IF EXISTS chunks_fts")
                self.conn.execute(
                    """
                    CREATE VIRTUAL TABLE chunks_fts USING fts5(
                        title,
                        breadcrumb,
                        tags,
                        cves,
                        content,
                        content='',
                        contentless_delete=1,
                        tokenize='porter unicode61 tokenchars ''-_'''
                    )
                    """
                )
                self.conn.execute(
                    "CREATE VIRTUAL TABLE chunks_fts_vocab USING fts5vocab(chunks_fts, row)"
                )
                self._rebuild_fts()
                self.conn.commit()
            except BaseException:
                if self.conn.in_transaction:
                    self.conn.rollback()
                raise
        self.conn.commit()

    def _rebuild_fts(self, batch_size: int = 5000) -> int:
        """Rebuild contentless chunks_fts from chunks, decompressing content in batches."""
        self.conn.execute("DELETE FROM chunks_fts")
        cur = self.conn.cursor()
        cur.row_factory = None
        last_id = 0
        total = 0
        while True:
            rows = cur.execute(
                """
                SELECT id, title, breadcrumb, tags, cves, content
                FROM chunks
                WHERE id > ?
                ORDER BY id ASC
                LIMIT ?
                """,
                (last_id, batch_size),
            ).fetchall()
            if not rows:
                break
            batch = []
            for cid, title, breadcrumb, tags, cves, raw_content in rows:
                last_id = int(cid)
                batch.append((last_id, title, breadcrumb, tags, cves, _decompress_text(raw_content)))
            self.conn.executemany(
                "INSERT INTO chunks_fts(rowid, title, breadcrumb, tags, cves, content) VALUES (?, ?, ?, ?, ?, ?)",
                batch,
            )
            total += len(batch)
        return total

    def close(self) -> None:
        with self._vec_lock:
            self._vec_index = None
            self._vec_mtime = 0.0
            self._vec_key = (0, 0, 0)
            self._meta_cache = None
            self._stats_cache = None
            self._stats_cache_key = None
        with self._stem_lock:
            stem_conn = self._stem_conn
            self._stem_conn = None
            self._stem_conn_spec = None
            self._stem_spec = None
            self._stem_spec_sig = None
            self._stem_cache.clear()
        if stem_conn is not None:
            try:
                stem_conn.close()
            except Exception:
                pass
        with self._conn_lock:
            conns = list(self._ro_conns)
            self._ro_conns.clear()
            write_conn = self._write_conn
            self._write_conn = None
        if write_conn is not None:
            conns.append(write_conn)
        for c in conns:
            try:
                c.close()
            except Exception:
                pass

    # ---- Write / Ingestion API ----

    def document_unchanged(self, source: str, rel_path: str, content_hash: str) -> bool:
        row = self.conn.execute(
            "SELECT content_hash FROM documents WHERE source = ? AND rel_path = ?",
            (source, rel_path),
        ).fetchone()
        return row is not None and row["content_hash"] == content_hash

    def _delete_docs_cascade(self, doc_ids: list[int]) -> tuple[list[int], int]:
        """Delete documents, queue embedded vectors, and remove chunks from contentless FTS5."""
        removed_chunk_ids: list[int] = []
        removed_vec_count = 0
        for start in range(0, len(doc_ids), 500):
            batch = doc_ids[start : start + 500]
            ph = ",".join("?" for _ in batch)
            rows = self.conn.execute(
                f"SELECT id, embedded FROM chunks WHERE doc_id IN ({ph})",
                batch,
            ).fetchall()
            if rows:
                cids = [int(r["id"]) for r in rows]
                removed_chunk_ids.extend(cids)
                vec_ids = [(int(r["id"]),) for r in rows if int(r["embedded"]) == 1]
                if vec_ids:
                    self.conn.executemany(
                        "INSERT OR IGNORE INTO deleted_vectors(chunk_id) VALUES (?)",
                        vec_ids,
                    )
                    removed_vec_count += len(vec_ids)
                self.conn.executemany(
                    "DELETE FROM chunks_fts WHERE rowid = ?",
                    [(cid,) for cid in cids],
                )
            self.conn.execute(f"DELETE FROM documents WHERE id IN ({ph})", batch)
        return removed_chunk_ids, removed_vec_count

    def delete_document(self, doc_id: int) -> dict:
        """Delete one document, its contentless FTS5 entries, and queue embedded vector removals."""
        if self.read_only:
            raise RuntimeError("delete_document requires a writable KnowledgeStore")
        exists = self.conn.execute("SELECT 1 FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if exists is None:
            return {"deleted": False, "doc_id": doc_id, "removed_chunks": 0, "removed_vectors": 0}
        if not self.conn.in_transaction:
            self.conn.execute("BEGIN")
        self.conn.execute("SAVEPOINT delete_document")
        try:
            removed_chunks, removed_vecs = self._delete_docs_cascade([doc_id])
            self.conn.execute("RELEASE SAVEPOINT delete_document")
        except Exception:
            try:
                self.conn.execute("ROLLBACK TO SAVEPOINT delete_document")
                self.conn.execute("RELEASE SAVEPOINT delete_document")
            except sqlite3.Error:
                pass
            raise
        self.conn.commit()
        with self._vec_lock:
            self._meta_cache = None
            self._stats_cache = None
            self._stats_cache_key = None
        return {
            "deleted": True,
            "doc_id": doc_id,
            "removed_chunks": len(removed_chunks),
            "removed_vectors": removed_vecs,
        }

    def prune_missing_source_docs(self, source: str, keep_rel_paths: set[str]) -> int:
        """Delete documents for `source` whose rel_path is absent from `keep_rel_paths`.

        Queues removed embedded chunk IDs in deleted_vectors so run_embedding_pass
        removes them from kb.usearch. No-op guard when keep_rel_paths is empty.
        """
        if self.read_only:
            raise RuntimeError("prune_missing_source_docs requires a writable KnowledgeStore")
        if not keep_rel_paths:
            return 0
        rows = self.conn.execute(
            "SELECT id, rel_path FROM documents WHERE source = ?",
            (source,),
        ).fetchall()
        stale_ids = [int(r["id"]) for r in rows if r["rel_path"] not in keep_rel_paths]
        if not stale_ids:
            return 0
        if not self.conn.in_transaction:
            self.conn.execute("BEGIN")
        self._delete_docs_cascade(stale_ids)
        self.conn.commit()
        with self._vec_lock:
            self._meta_cache = None
            self._stats_cache = None
            self._stats_cache_key = None
        return len(stale_ids)

    def vacuum(self) -> None:
        """Checkpoint WAL and compact SQLite database pages."""
        if self.read_only:
            raise RuntimeError("vacuum requires a writable KnowledgeStore")
        self.conn.commit()
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.conn.execute("VACUUM")
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def maintenance(self) -> None:
        """Run lightweight FTS5 merge, SQLite query-planner optimize, and WAL truncate."""
        if self.read_only:
            raise RuntimeError("maintenance requires a writable KnowledgeStore")
        self.conn.execute("INSERT INTO chunks_fts(chunks_fts) VALUES('optimize')")
        self.conn.execute("PRAGMA optimize")
        self.conn.commit()
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def upsert_document(
        self,
        *,
        source: str,
        category: str,
        rel_path: str,
        title: str,
        url: str,
        tags: list[str],
        cves: list[str],
        full_text: str,
        sections_with_chunks: list[tuple[str, str, str, list[str]]],
        cve_entries: Optional[list[tuple[str, str, bool, str]]] = None,
        package_entries: Optional[list[tuple[str, str, str, str, str, str, str, str, str]]] = None,
        content_hash: Optional[str] = None,
        embed_chunks: bool = True,
    ) -> tuple[int, list[int], list[int]]:
        """Insert or replace one document, its sections, chunks, CVE, and package entries.

        sections_with_chunks: list of (heading, breadcrumb, section_content, [chunk_texts])
        cve_entries: optional list of (cve_id, severity, is_kev, summary)
        package_entries: optional list of
            (advisory_id, cve_id, ecosystem, package_name, introduced, fixed, last_affected, severity, summary)
        embed_chunks: when False, marks chunks embedded=2 (lexical-only: searchable via
            FTS5 BM25 and cve_index without diluting the dense HNSW vector index).
        Returns (doc_id, new_chunk_ids, removed_chunk_ids).
        """
        c_hash = content_hash or sha256_text(full_text)
        tags_str = " ".join(dict.fromkeys(t.strip() for t in tags if t and t.strip()))
        cves_str = " ".join(dict.fromkeys(c.upper() for c in cves if c))
        now = int(time.time())

        removed_chunk_ids: list[int] = []
        existing = self.conn.execute(
            "SELECT id, content_hash FROM documents WHERE source = ? AND rel_path = ?",
            (source, rel_path),
        ).fetchone()
        if existing is not None and existing["content_hash"] == c_hash:
            return int(existing["id"]), [], []

        if not self.conn.in_transaction:
            self.conn.execute("BEGIN")
        self.conn.execute("SAVEPOINT upsert_document")
        try:
            if existing is not None:
                removed_chunk_ids, _ = self._delete_docs_cascade([int(existing["id"])])

            joined = "\n\n".join(
                sec_content for _, _, sec_content, _ in sections_with_chunks if sec_content
            )
            if sections_with_chunks and (
                full_text.strip() == joined.strip() or len(full_text) <= len(joined) + 4
            ):
                stored_full_text: str | bytes = ""
            else:
                stored_full_text = _compress_text(full_text)

            cur = self.conn.execute(
                """
                INSERT INTO documents(source, category, rel_path, title, url, tags, cves, content_hash, full_text, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (source, category, rel_path, title, url, tags_str, cves_str, c_hash, stored_full_text, now),
            )
            doc_id = int(cur.lastrowid)

            single_section = len(sections_with_chunks) == 1
            new_chunk_ids: list[int] = []
            fts_rows: list[tuple[int, str, str, str, str, str]] = []
            for idx, (heading, breadcrumb, sec_content, chunk_texts) in enumerate(sections_with_chunks):
                clean_chunks = [ch.strip() for ch in chunk_texts if ch and ch.strip()]
                if len(clean_chunks) == 1 and sec_content == clean_chunks[0]:
                    stored_sec_content: str | bytes = ""
                else:
                    stored_sec_content = _compress_text(sec_content)
                sec_cur = self.conn.execute(
                    """
                    INSERT INTO sections(doc_id, section_idx, heading, breadcrumb, content, char_len)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (doc_id, idx, heading, breadcrumb, stored_sec_content, len(sec_content)),
                )
                section_id = int(sec_cur.lastrowid)
                for ch_clean in clean_chunks:
                    ch_cves = extract_cves(breadcrumb + "\n" + ch_clean)
                    if ch_cves:
                        ch_cves_str = " ".join(ch_cves)
                    elif single_section:
                        ch_cves_str = cves_str
                    else:
                        ch_cves_str = ""
                    embed_flag = 0 if embed_chunks else 2
                    ch_cur = self.conn.execute(
                        """
                        INSERT INTO chunks(doc_id, section_id, source, category, title, breadcrumb, tags, cves, content, content_hash, embedded)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            doc_id,
                            section_id,
                            source,
                            category,
                            title,
                            breadcrumb,
                            tags_str,
                            ch_cves_str,
                            _compress_text(ch_clean),
                            "",
                            embed_flag,
                        ),
                    )
                    cid = int(ch_cur.lastrowid)
                    new_chunk_ids.append(cid)
                    fts_rows.append((cid, title, breadcrumb, tags_str, ch_cves_str, ch_clean))

            if fts_rows:
                self.conn.executemany(
                    "INSERT INTO chunks_fts(rowid, title, breadcrumb, tags, cves, content) VALUES (?, ?, ?, ?, ?, ?)",
                    fts_rows,
                )

            if cve_entries:
                for cve_id, severity, is_kev, summary in cve_entries:
                    self.conn.execute(
                        """
                        INSERT OR REPLACE INTO cve_index(cve_id, doc_id, source, severity, is_kev, summary)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (cve_id.upper(), doc_id, source, severity or "", 1 if is_kev else 0, summary[:500]),
                    )
            elif cves:
                summary = title[:240]
                for cve_id in cves[:20]:
                    self.conn.execute(
                        """
                        INSERT OR IGNORE INTO cve_index(cve_id, doc_id, source, severity, is_kev, summary)
                        VALUES (?, ?, ?, '', 0, ?)
                        """,
                        (cve_id.upper(), doc_id, source, summary),
                    )
            ghsa_ids = extract_ghsa_ids(title + "\n" + full_text[:1000])
            if ghsa_ids:
                ghsa_sev = cve_entries[0][1] if cve_entries else ""
                ghsa_summary = (cve_entries[0][3] if cve_entries else title)[:500]
                for ghsa_id in ghsa_ids[:10]:
                    self.conn.execute(
                        """
                        INSERT OR IGNORE INTO cve_index(cve_id, doc_id, source, severity, is_kev, summary)
                        VALUES (?, ?, ?, ?, 0, ?)
                        """,
                        (ghsa_id, doc_id, source, ghsa_sev or "", ghsa_summary),
                    )
            if package_entries:
                pkg_rows = []
                for adv_id, cve_id, eco, pkg_name, intro, fix, last_aff, sev, summ in package_entries:
                    p_norm = normalize_package(pkg_name)
                    if not p_norm:
                        continue
                    pkg_rows.append(
                        (
                            doc_id,
                            (adv_id or "").strip().upper(),
                            (cve_id or "").strip().upper(),
                            normalize_ecosystem(eco or ""),
                            pkg_name.strip(),
                            p_norm,
                            extract_package_artifact(p_norm),
                            (intro or "").strip(),
                            (fix or "").strip(),
                            (last_aff or "").strip(),
                            (sev or "").strip().lower(),
                            (summ or title)[:240],
                        )
                    )
                if pkg_rows:
                    self.conn.executemany(
                        """
                        INSERT INTO advisory_packages(
                            doc_id, advisory_id, cve_id, ecosystem, package_name, package_norm, artifact_norm,
                            introduced, fixed, last_affected, severity, summary
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        pkg_rows,
                    )

            self.conn.execute("RELEASE SAVEPOINT upsert_document")
        except Exception:
            try:
                self.conn.execute("ROLLBACK TO SAVEPOINT upsert_document")
                self.conn.execute("RELEASE SAVEPOINT upsert_document")
            except sqlite3.Error:
                pass
            raise

        with self._vec_lock:
            self._meta_cache = None
            self._stats_cache = None
            self._stats_cache_key = None
        return doc_id, new_chunk_ids, removed_chunk_ids

    def get_deleted_vector_ids(self) -> list[int]:
        try:
            rows = self.conn.execute("SELECT chunk_id FROM deleted_vectors ORDER BY chunk_id ASC").fetchall()
            return [int(r["chunk_id"]) for r in rows]
        except sqlite3.OperationalError:
            return []

    def clear_deleted_vector_ids(self, chunk_ids: list[int]) -> None:
        if not chunk_ids:
            return
        self.conn.executemany(
            "DELETE FROM deleted_vectors WHERE chunk_id = ?", [(cid,) for cid in chunk_ids]
        )
        self.conn.commit()

    def update_ingestion_state(
        self,
        source: str,
        phase: int,
        status: str,
        revision: str = "",
        error: str = "",
    ) -> None:
        doc_count = int(
            self.conn.execute(
                "SELECT COUNT(*) FROM documents WHERE source = ?", (source,)
            ).fetchone()[0]
        )
        chunk_count = int(
            self.conn.execute(
                "SELECT COUNT(*) FROM chunks WHERE source = ?", (source,)
            ).fetchone()[0]
        )
        self.conn.execute(
            """
            INSERT INTO ingestion_state(source, phase, status, doc_count, chunk_count, revision, updated_at, error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(source) DO UPDATE SET
                phase = excluded.phase,
                status = excluded.status,
                doc_count = excluded.doc_count,
                chunk_count = excluded.chunk_count,
                revision = CASE WHEN excluded.revision != '' THEN excluded.revision ELSE ingestion_state.revision END,
                updated_at = excluded.updated_at,
                error = excluded.error
            """,
            (source, phase, status, doc_count, chunk_count, revision, int(time.time()), error[:500]),
        )
        self.conn.commit()

    def known_cve_ids(self, exclude_source: Optional[str] = None) -> set[str]:
        """Return all CVE IDs currently present in cve_index, optionally excluding one source."""
        if exclude_source:
            rows = self.conn.execute(
                "SELECT DISTINCT cve_id FROM cve_index WHERE source != ?",
                (exclude_source,),
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT DISTINCT cve_id FROM cve_index").fetchall()
        return {r["cve_id"] for r in rows}

    def iter_unembedded_chunks(
        self,
        batch_size: int = 256,
        *,
        source: Optional[str] = None,
        doc_ids: Optional[list[int]] = None,
    ) -> Iterable[list[tuple[int, str]]]:
        """Yield batches of (chunk_id, text_for_embedding) where embedded = 0."""
        if doc_ids is not None and not doc_ids:
            return
        filters = ["embedded = 0", "id > ?"]
        base_params: list = []
        if source:
            filters.append("source = ?")
            base_params.append(source)
        if doc_ids is not None:
            ph = ",".join("?" for _ in doc_ids)
            filters.append(f"doc_id IN ({ph})")
            base_params.extend(int(d) for d in doc_ids)
        where_sql = " AND ".join(filters)

        last_id = 0
        while True:
            rows = self.conn.execute(
                f"""
                SELECT id, source, category, breadcrumb, tags, cves, content
                FROM chunks
                WHERE {where_sql}
                ORDER BY id ASC
                LIMIT ?
                """,
                (last_id, *base_params, batch_size),
            ).fetchall()
            if not rows:
                break
            batch: list[tuple[int, str]] = []
            for r in rows:
                last_id = int(r["id"])
                header = f"[{r['category']}|{r['source']}] {r['breadcrumb']}"
                if r["tags"]:
                    tag_tokens = r["tags"].split()[:6]
                    if tag_tokens:
                        header = f"{header} ({', '.join(tag_tokens)})"
                if r["cves"]:
                    cve_tokens = r["cves"].split()[:8]
                    if cve_tokens:
                        header = f"{header} [{' '.join(cve_tokens)}]"
                text = f"{header}\n{_decompress_text(r['content'])}"
                batch.append((last_id, text))
            yield batch

    def mark_chunks_embedded(self, chunk_ids: list[int]) -> None:
        if not chunk_ids:
            return
        self.conn.executemany(
            "UPDATE chunks SET embedded = 1 WHERE id = ?", [(cid,) for cid in chunk_ids]
        )
        self.conn.commit()
        with self._vec_lock:
            self._meta_cache = None
            self._stats_cache = None
            self._stats_cache_key = None

    # ---- Vector Index (USearch HNSW f16) & Lightweight Filter Cache ----

    def open_writable_vector_index(self) -> Index:
        idx = Index(
            ndim=EMBED_DIM,
            metric="cos",
            dtype="f16",
            connectivity=16,
            expansion_add=128,
            expansion_search=64,
        )
        if self.vec_path.exists() and self.vec_path.stat().st_size > 0:
            idx.load(str(self.vec_path))
        return idx

    def save_vector_index_atomic(self, idx: Index) -> None:
        tmp_path = self.vec_path.with_suffix(f".usearch.{os.getpid()}.tmp")
        try:
            idx.save(str(tmp_path))
            os.replace(tmp_path, self.vec_path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        with self._vec_lock:
            self._vec_index = None
            self._vec_mtime = 0.0
            self._vec_key = (0, 0, 0)
            self._meta_cache = None

    def get_readonly_vector_index_with_sig(self) -> tuple[Optional[Index], CacheSignature]:
        with self._vec_lock:
            sig = self.cache_signature()
            try:
                vst = self.vec_path.stat()
            except OSError:
                return None, sig
            if vst.st_size == 0:
                return None, sig
            vec_key = (vst.st_mtime_ns, vst.st_size, vst.st_ino)
            if self._vec_index is not None and self._vec_key == vec_key:
                return self._vec_index, sig
            idx = Index(
                ndim=EMBED_DIM,
                metric="cos",
                dtype="f16",
                connectivity=16,
                expansion_add=128,
                expansion_search=64,
            )
            try:
                idx.view(str(self.vec_path))
            except (OSError, RuntimeError):
                return None, sig
            self._vec_index = idx
            self._vec_mtime = vst.st_mtime
            self._vec_key = vec_key
            self._meta_cache = None
            return idx, self.cache_signature()

    def get_readonly_vector_index(self) -> Optional[Index]:
        idx, _ = self.get_readonly_vector_index_with_sig()
        return idx

    def cache_signature(self) -> CacheSignature:
        """Lightweight (db_mtime_ns, db_size, wal_mtime_ns, wal_size, vec_mtime_ns, vec_ino)
        signature for read caches. Including the WAL file and vector inode ensures caches
        invalidate immediately during concurrent secrag-ingest before a WAL checkpoint occurs."""
        try:
            st = self.db_path.stat()
            db_m, db_s = st.st_mtime_ns, st.st_size
        except OSError:
            db_m, db_s = 0, 0
        wal_path = Path(str(self.db_path) + "-wal")
        try:
            wst = wal_path.stat()
            wal_m, wal_s = wst.st_mtime_ns, wst.st_size
        except OSError:
            wal_m, wal_s = 0, 0
        try:
            vst = self.vec_path.stat()
            vec_m, vec_ino = vst.st_mtime_ns, vst.st_ino
        except OSError:
            vec_m, vec_ino = 0, 0
        return (db_m, db_s, wal_m, wal_s, vec_m, vec_ino)

    def _get_meta_cache(self, sig: Optional[CacheSignature] = None) -> _MetaCache:
        if sig is None:
            sig = self.cache_signature()
        with self._vec_lock:
            if self._meta_cache is not None and self._meta_cache.sig == sig:
                return self._meta_cache

            cur = self.conn.cursor()
            cur.row_factory = None
            max_row = cur.execute("SELECT MAX(id) FROM chunks WHERE embedded = 1").fetchone()
            if not max_row or max_row[0] is None:
                cache = _MetaCache(sig, 0, {}, {}, np.zeros(1, dtype=np.uint16), np.zeros(1, dtype=np.uint16), {}, {})
                self._meta_cache = cache
                return cache

            max_id = int(max_row[0])
            cat_to_id: dict[str, int] = {}
            src_to_id: dict[str, int] = {}
            cat_arr = np.zeros(max_id + 1, dtype=np.uint16)
            src_arr = np.zeros(max_id + 1, dtype=np.uint16)
            cat_lists: dict[str, Optional[list[int]]] = {}
            src_lists: dict[str, Optional[list[int]]] = {}

            cur.execute("SELECT id, category, source FROM chunks WHERE embedded = 1")
            while True:
                batch = cur.fetchmany(16384)
                if not batch:
                    break
                for cid_raw, cat, src in batch:
                    cid = int(cid_raw)
                    if cid > max_id:
                        continue
                    cnum = cat_to_id.get(cat)
                    if cnum is None:
                        cnum = len(cat_to_id) + 1
                        cat_to_id[cat] = cnum
                    snum = src_to_id.get(src)
                    if snum is None:
                        snum = len(src_to_id) + 1
                        src_to_id[src] = snum
                    cat_arr[cid] = cnum
                    src_arr[cid] = snum
                    clist = cat_lists.get(cat)
                    if clist is None:
                        if cat not in cat_lists:
                            cat_lists[cat] = [cid]
                    elif len(clist) >= EXACT_SUBSET_THRESHOLD:
                        cat_lists[cat] = None
                    else:
                        clist.append(cid)
                    slist = src_lists.get(src)
                    if slist is None:
                        if src not in src_lists:
                            src_lists[src] = [cid]
                    elif len(slist) >= EXACT_SUBSET_THRESHOLD:
                        src_lists[src] = None
                    else:
                        slist.append(cid)

            cat_embed_ids = {
                k: np.asarray(v, dtype=np.uint64)
                for k, v in cat_lists.items()
                if v is not None
            }
            src_embed_ids = {
                k: np.asarray(v, dtype=np.uint64)
                for k, v in src_lists.items()
                if v is not None
            }
            cache = _MetaCache(
                sig=sig,
                max_id=max_id,
                cat_to_id=cat_to_id,
                src_to_id=src_to_id,
                cat_arr=cat_arr,
                src_arr=src_arr,
                cat_embed_ids=cat_embed_ids,
                src_embed_ids=src_embed_ids,
            )
            self._meta_cache = cache
            return cache

    # ---- Read / Search API ----

    def _get_fts_tokenize_spec(self) -> str:
        sig = self.cache_signature()
        with self._stem_lock:
            if self._stem_spec is not None and self._stem_spec_sig == sig:
                return self._stem_spec
        spec = DEFAULT_FTS_TOKENIZE
        try:
            row = self.conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'chunks_fts'"
            ).fetchone()
            if row is not None and row["sql"]:
                m = _TOKENIZE_CLAUSE_RE.search(row["sql"])
                if m:
                    spec = m.group(1).replace("''", "'")
        except sqlite3.OperationalError:
            pass
        with self._stem_lock:
            self._stem_spec = spec
            self._stem_spec_sig = sig
        return spec

    def _fts5_stems(self, text: str) -> tuple[str, ...]:
        """Tokenize and Porter-stem text using SQLite FTS5 with chunks_fts's exact tokenizer."""
        spec = self._get_fts_tokenize_spec()
        cache_key = (spec, text)
        with self._stem_lock:
            cached = self._stem_cache.get(cache_key)
            if cached is not None:
                self._stem_cache.move_to_end(cache_key)
                return cached

            if self._stem_conn is None or self._stem_conn_spec != spec:
                if self._stem_conn is not None:
                    try:
                        self._stem_conn.close()
                    except Exception:
                        pass
                sconn = sqlite3.connect(":memory:", check_same_thread=False)
                escaped = spec.replace("'", "''")
                sconn.execute(f"CREATE VIRTUAL TABLE stem_fts USING fts5(x, tokenize='{escaped}')")
                sconn.execute("CREATE VIRTUAL TABLE stem_vocab USING fts5vocab(stem_fts, row)")
                self._stem_conn = sconn
                self._stem_conn_spec = spec

            self._stem_conn.execute("DELETE FROM stem_fts")
            self._stem_conn.execute("INSERT INTO stem_fts(rowid, x) VALUES (1, ?)", (text,))
            stems = tuple(
                str(r[0])
                for r in self._stem_conn.execute("SELECT term FROM stem_vocab").fetchall()
            )
            self._stem_conn.execute("DELETE FROM stem_fts")

            self._stem_cache[cache_key] = stems
            self._stem_cache.move_to_end(cache_key)
            while len(self._stem_cache) > _STEM_CACHE_MAX:
                self._stem_cache.popitem(last=False)
            return stems

    def _single_term_doc_freq(self, low: str) -> int:
        stems = self._fts5_stems(low)
        if not stems:
            return 0
        if len(stems) == 1:
            row = self.conn.execute(
                "SELECT doc FROM chunks_fts_vocab WHERE term = ?", (stems[0],)
            ).fetchone()
            self._has_vocab = True
            self._vocab_missing_sig = None
            return int(row["doc"]) if row is not None else 0
        placeholders = ",".join("?" for _ in stems)
        rows = self.conn.execute(
            f"SELECT term, doc FROM chunks_fts_vocab WHERE term IN ({placeholders})",
            stems,
        ).fetchall()
        self._has_vocab = True
        self._vocab_missing_sig = None
        doc_by_term = {str(r["term"]): int(r["doc"]) for r in rows}
        if any(s not in doc_by_term for s in stems):
            return 0
        return min(doc_by_term[s] for s in stems)

    def _token_doc_freq(self, token: str) -> int:
        """Return exact FTS5 document frequency via SQLite Porter stemming + chunks_fts_vocab."""
        if self._vocab_missing_sig is not None:
            if self._vocab_missing_sig == self.cache_signature():
                return 1000
            self._vocab_missing_sig = None
            self._has_vocab = None
        low = token.lower().strip(".:/")
        if not low:
            return 0
        try:
            return self._single_term_doc_freq(low)
        except sqlite3.OperationalError as exc:
            if "no such table" in str(exc).lower():
                self._has_vocab = False
                self._vocab_missing_sig = self.cache_signature()
            return 1000

    def fts_search(
        self,
        query: str,
        *,
        category: Optional[str] = None,
        source: Optional[str] = None,
        exclude_categories: Optional[tuple[str, ...]] = None,
        limit: int = 40,
    ) -> list[tuple[int, float]]:
        tokens = extract_fts5_tokens(query)
        if not tokens:
            return []

        where_extra = []
        params_extra: list[object] = []
        if category:
            where_extra.append("c.category = ?")
            params_extra.append(category.lower())
        if source:
            where_extra.append("c.source = ?")
            params_extra.append(source.lower())
        if exclude_categories and not category:
            ex = [c.lower() for c in exclude_categories if c]
            if ex:
                placeholders = ",".join("?" for _ in ex)
                where_extra.append(f"c.category NOT IN ({placeholders})")
                params_extra.extend(ex)
        extra_sql = (" AND " + " AND ".join(where_extra)) if where_extra else ""

        sql = f"""
            SELECT c.id, bm25(chunks_fts, 4.0, 3.0, 2.0, 6.0, 1.0) AS score
            FROM chunks_fts
            JOIN chunks c ON c.id = chunks_fts.rowid
            WHERE chunks_fts MATCH ?{extra_sql}
            ORDER BY score ASC
            LIMIT ?
        """

        results: list[tuple[int, float]] = []
        seen: set[int] = set()

        def _run_and_merge(fts_expr: str) -> None:
            if not fts_expr or len(results) >= limit:
                return
            try:
                rows = self.conn.execute(sql, [fts_expr, *params_extra, limit]).fetchall()
            except sqlite3.OperationalError:
                return
            for r in rows:
                cid = int(r["id"])
                if cid not in seen:
                    seen.add(cid)
                    results.append((cid, float(r["score"])))
                    if len(results) >= limit:
                        break

        # 1. Exact full AND (always fast)
        _run_and_merge(" AND ".join(_quote_fts_token(t) for t in tokens))
        if len(results) >= min(limit, 12):
            return results

        # 1b. Security acronym/synonym recall expansion (e.g. BOLA->IDOR, ATO->account takeover,
        #     WCD->cache deception, TOCTOU->race condition) when exact AND is sparse.
        if len(results) < min(limit, 8):
            syns = expand_fts5_synonyms(tokens)
            if syns:
                base_non_acro = [t for t in tokens if t.lower() not in SECURITY_SYNONYMS][:2]
                syn_terms = base_non_acro + syns[:2]
                if len(syn_terms) >= 2:
                    _run_and_merge(" AND ".join(_quote_fts_token(t) for t in syn_terms))
        if len(results) >= min(limit, 12) or len(tokens) == 1:
            return results

        # 2. IDF-aware progressive relaxation: rank tokens rarest-first so common words
        #    ('object', 'authorization', 'level', 'file') never trigger a 3s full-table OR scan.
        scored_tokens = sorted(
            ((self._token_doc_freq(t), -len(t), t) for t in tokens),
            key=lambda x: (x[0] if x[0] > 0 else 1_000_000_000, x[1]),
        )
        present_tokens = [(df, t) for df, _, t in scored_tokens if df > 0]
        if not present_tokens:
            present_tokens = [(df, t) for df, _, t in scored_tokens]

        if len(present_tokens) >= 3:
            _run_and_merge(" AND ".join(_quote_fts_token(t) for _, t in present_tokens[:3]))
        if len(results) < min(limit, 12) and len(present_tokens) >= 2:
            _run_and_merge(" AND ".join(_quote_fts_token(t) for _, t in present_tokens[:2]))
        if len(results) < min(limit, 12):
            selective = [t for df, t in present_tokens if df <= FTS_SELECTIVE_DF_CAP][:3]
            if not selective:
                selective = [t for _, t in present_tokens[:2]]
            _run_and_merge(" OR ".join(_quote_fts_token(t) for t in selective))

        return results

    def vector_search(
        self,
        query_vec: np.ndarray,
        *,
        category: Optional[str] = None,
        source: Optional[str] = None,
        exclude_categories: Optional[tuple[str, ...]] = None,
        limit: int = 40,
    ) -> list[tuple[int, float]]:
        idx, sig = self.get_readonly_vector_index_with_sig()
        if idx is None or len(idx) == 0:
            return []

        cat = category.lower() if category else None
        src = source.lower() if source else None
        excl_cats = tuple(c.lower() for c in (exclude_categories or ()) if c) if not cat else ()
        q = query_vec.astype(np.float32)

        if cat or src or excl_cats:
            meta = self._get_meta_cache(sig)
            # Small-subset fast path: exact SIMD dot product -> 100% recall in ~15-60 ms!
            subset: Optional[np.ndarray] = None
            if cat and not src and cat in meta.cat_embed_ids:
                subset = meta.cat_embed_ids[cat]
            elif src and not cat and not excl_cats and src in meta.src_embed_ids:
                subset = meta.src_embed_ids[src]
            elif cat and src:
                base = meta.cat_embed_ids.get(cat)
                if base is None:
                    base = meta.src_embed_ids.get(src)
                if base is not None and len(base) > 0:
                    want_c = meta.cat_to_id.get(cat, 0)
                    want_s = meta.src_to_id.get(src, 0)
                    b_int = base.astype(np.int64)
                    mask = (b_int <= meta.max_id) & (meta.cat_arr[b_int] == want_c) & (meta.src_arr[b_int] == want_s)
                    subset = base[mask]

            if subset is not None:
                if len(subset) == 0:
                    return []
                raw_vecs = idx.get(subset)
                if raw_vecs is None:
                    return []
                vecs: Optional[np.ndarray] = None
                if isinstance(raw_vecs, np.ndarray):
                    vecs = raw_vecs.astype(np.float32, copy=False)
                else:
                    try:
                        candidate = np.asarray(raw_vecs, dtype=np.float32)
                        if candidate.ndim == 2 and candidate.shape[1] == EMBED_DIM:
                            vecs = candidate
                        elif candidate.ndim == 1 and len(subset) == 1 and candidate.shape[0] == EMBED_DIM:
                            vecs = candidate.reshape(1, -1)
                    except (ValueError, TypeError):
                        vecs = None
                    if vecs is None:
                        keep_pairs = [(int(k), v) for k, v in zip(subset, raw_vecs) if v is not None]
                        if not keep_pairs:
                            return []
                        subset = np.asarray([p[0] for p in keep_pairs], dtype=np.uint64)
                        vecs = np.asarray([p[1] for p in keep_pairs], dtype=np.float32)
                if vecs.ndim == 1:
                    vecs = vecs.reshape(1, -1)
                # Guard against missing/removed keys returning NaN or zero vectors
                valid = np.isfinite(vecs).all(axis=1) & (np.abs(vecs).sum(axis=1) > 0)
                if not np.any(valid):
                    return []
                subset = subset[valid]
                vecs = vecs[valid]
                sims = vecs @ q
                k = min(limit, len(sims))
                if k == len(sims):
                    order = np.argsort(sims)[::-1]
                else:
                    part = np.argpartition(sims, -k)[-k:]
                    order = part[np.argsort(sims[part])[::-1]]
                return [(int(subset[i]), float(1.0 - sims[i])) for i in order]

            # Large category/source or exclude-category pass: global HNSW + O(1) uint8 array filtering
            want_c = meta.cat_to_id.get(cat, -1) if cat else 0
            want_s = meta.src_to_id.get(src, -1) if src else 0
            if (cat and want_c < 0) or (src and want_s < 0):
                return []
            excl_c_ids = [meta.cat_to_id[c] for c in excl_cats if c in meta.cat_to_id]
            fetch_k = min(len(idx), max(limit * 6, 300))
            for _attempt in range(2):
                matches = idx.search(q, fetch_k)
                keys = np.asarray(matches.keys, dtype=np.int64)
                dists = np.asarray(matches.distances, dtype=np.float32)
                in_bounds = (keys >= 0) & (keys <= meta.max_id)
                safe_keys = np.where(in_bounds, keys, 0)
                mask = in_bounds & (meta.cat_arr[safe_keys] != 0)
                if cat:
                    mask = mask & (meta.cat_arr[safe_keys] == want_c)
                if src:
                    mask = mask & (meta.src_arr[safe_keys] == want_s)
                for ec_id in excl_c_ids:
                    mask = mask & (meta.cat_arr[safe_keys] != ec_id)
                filtered_keys = keys[mask][:limit]
                filtered_dists = dists[mask][:limit]
                if len(filtered_keys) >= limit or fetch_k >= len(idx):
                    return [(int(k), float(d)) for k, d in zip(filtered_keys, filtered_dists)]
                fetch_k = min(len(idx), fetch_k * 4)
            return [(int(k), float(d)) for k, d in zip(filtered_keys, filtered_dists)]

        meta = self._get_meta_cache(sig)
        fetch_k = min(len(idx), max(limit * 2, limit + 16))
        for _attempt in range(2):
            matches = idx.search(q, fetch_k)
            keys = np.asarray(matches.keys, dtype=np.int64)
            dists = np.asarray(matches.distances, dtype=np.float32)
            in_bounds = (keys >= 0) & (keys <= meta.max_id)
            safe_keys = np.where(in_bounds, keys, 0)
            mask = in_bounds & (meta.cat_arr[safe_keys] != 0)
            filtered_keys = keys[mask][:limit]
            filtered_dists = dists[mask][:limit]
            if len(filtered_keys) >= limit or fetch_k >= len(idx):
                return [(int(k), float(d)) for k, d in zip(filtered_keys, filtered_dists)]
            fetch_k = min(len(idx), fetch_k * 4)
        return [(int(k), float(d)) for k, d in zip(filtered_keys, filtered_dists)]

    def get_chunk_meta_by_ids(self, chunk_ids: list[int]) -> dict[int, ChunkMeta]:
        if not chunk_ids:
            return {}
        placeholders = ",".join("?" for _ in chunk_ids)
        rows = self.conn.execute(
            f"""
            SELECT id, doc_id, section_id, source, category
            FROM chunks
            WHERE id IN ({placeholders})
            """,
            chunk_ids,
        ).fetchall()
        return {
            int(r["id"]): ChunkMeta(
                chunk_id=int(r["id"]),
                doc_id=int(r["doc_id"]),
                section_id=int(r["section_id"]),
                source=r["source"],
                category=r["category"],
            )
            for r in rows
        }

    def get_first_chunk_ids_for_sections(
        self, pairs: list[tuple[Optional[int], int]]
    ) -> list[int]:
        if not pairs:
            return []
        sec_ids = list(dict.fromkeys(int(sec_id) for _, sec_id in pairs if sec_id))
        if not sec_ids:
            return []
        placeholders = ",".join("?" for _ in sec_ids)
        rows = self.conn.execute(
            f"""
            SELECT doc_id, section_id, MIN(id) AS first_id
            FROM chunks
            WHERE section_id IN ({placeholders})
            GROUP BY doc_id, section_id
            """,
            sec_ids,
        ).fetchall()
        by_pair: dict[tuple[int, int], int] = {}
        by_sec: dict[int, int] = {}
        for r in rows:
            did, sid, cid = int(r["doc_id"]), int(r["section_id"]), int(r["first_id"])
            by_pair[(did, sid)] = cid
            if sid not in by_sec or cid < by_sec[sid]:
                by_sec[sid] = cid
        out: list[int] = []
        for doc_id, sec_id in pairs:
            cid = by_pair.get((int(doc_id), int(sec_id))) if doc_id is not None else by_sec.get(int(sec_id))
            if cid is not None:
                out.append(cid)
        return out

    def get_chunks_by_ids(self, chunk_ids: list[int]) -> dict[int, ChunkRecord]:
        if not chunk_ids:
            return {}
        placeholders = ",".join("?" for _ in chunk_ids)
        rows = self.conn.execute(
            f"""
            SELECT id, doc_id, section_id, source, category, title, breadcrumb, tags, cves, content
            FROM chunks
            WHERE id IN ({placeholders})
            """,
            chunk_ids,
        ).fetchall()
        return {
            int(r["id"]): ChunkRecord(
                chunk_id=int(r["id"]),
                doc_id=int(r["doc_id"]),
                section_id=int(r["section_id"]),
                source=r["source"],
                category=r["category"],
                title=r["title"],
                breadcrumb=r["breadcrumb"],
                tags=r["tags"],
                cves=r["cves"],
                content=_decompress_text(r["content"]),
            )
            for r in rows
        }

    def _has_sections_char_len(self) -> bool:
        if getattr(self, "_has_sec_char_len_cached", False):
            return True
        cols = {
            str(r["name"])
            for r in self.conn.execute("PRAGMA table_info(sections)").fetchall()
        }
        has_col = "char_len" in cols
        if has_col:
            self._has_sec_char_len_cached = True
        return has_col

    def _resolve_section_content(self, section_id: int, raw_content: object) -> str:
        """Decode sections.content, falling back to the 1st chunk when deduplicated to ''."""
        txt = _decompress_text(raw_content)
        if txt:
            return txt
        row = self.conn.execute(
            "SELECT content FROM chunks WHERE section_id = ? ORDER BY id ASC LIMIT 1",
            (section_id,),
        ).fetchone()
        if row is not None and row["content"]:
            return _decompress_text(row["content"])
        return ""

    def _load_document_text(self, doc_id: int) -> str:
        row = self.conn.execute("SELECT full_text FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if row is not None and row["full_text"]:
            ft = _decompress_text(row["full_text"])
            if ft:
                return ft
        sec_rows = self.conn.execute(
            "SELECT id, content FROM sections WHERE doc_id = ? ORDER BY section_idx ASC",
            (doc_id,),
        ).fetchall()
        parts: list[str] = []
        for r in sec_rows:
            txt = self._resolve_section_content(int(r["id"]), r["content"])
            if txt:
                parts.append(txt)
        return "\n\n".join(parts)

    def compact_redundant_full_text(self) -> int:
        """Losslessly clear documents.full_text where sections already capture the full text."""
        if self.read_only:
            raise RuntimeError("compact_redundant_full_text requires a writable KnowledgeStore")
        cleared = 0
        last_id = 0
        while True:
            docs = self.conn.execute(
                """
                SELECT id, full_text
                FROM documents
                WHERE id > ?
                  AND typeof(full_text) = 'text'
                  AND full_text != ''
                  AND EXISTS (SELECT 1 FROM sections s WHERE s.doc_id = documents.id)
                ORDER BY id ASC
                LIMIT 2000
                """,
                (last_id,),
            ).fetchall()
            if not docs:
                break
            min_id = int(docs[0]["id"])
            max_id = int(docs[-1]["id"])
            sec_by_doc: dict[int, list[str]] = {}
            for sr in self.conn.execute(
                "SELECT doc_id, id, content FROM sections WHERE doc_id BETWEEN ? AND ? ORDER BY doc_id ASC, section_idx ASC",
                (min_id, max_id),
            ).fetchall():
                txt = self._resolve_section_content(int(sr["id"]), sr["content"])
                if txt:
                    sec_by_doc.setdefault(int(sr["doc_id"]), []).append(txt)
            to_clear: list[tuple[int]] = []
            for d in docs:
                did = int(d["id"])
                last_id = did
                secs = sec_by_doc.get(did)
                if not secs:
                    continue
                ft = _decompress_text(d["full_text"])
                joined = "\n\n".join(secs)
                if ft.strip() == joined.strip() or len(ft) <= len(joined) + 4:
                    to_clear.append((did,))
            if to_clear:
                self.conn.executemany(
                    "UPDATE documents SET full_text = '' WHERE id = ?", to_clear
                )
                self.conn.commit()
                cleared += len(to_clear)
        return cleared

    def compact_storage(self, vacuum: bool = True) -> dict:
        """Losslessly compact storage (dedup, zlib, contentless FTS5, WITHOUT ROWID, VACUUM)."""
        if self.read_only:
            raise RuntimeError("compact_storage requires a writable KnowledgeStore")

        summary: dict = {
            "full_text_cleared": 0,
            "full_text_compressed": 0,
            "sections_char_len_filled": 0,
            "sections_deduped": 0,
            "sections_compressed": 0,
            "chunks_compressed": 0,
            "chunks_hash_cleared": 0,
            "fts_migrated": False,
            "fts_rebuilt_rows": 0,
            "indexes_dropped": 0,
            "without_rowid_migrated": [],
            "deleted_vectors_drained": 0,
            "vacuumed": False,
        }

        self.conn.commit()
        cur = self.conn.cursor()
        cur.row_factory = None

        # 1. Ensure sections.char_len and advisory_packages.artifact_norm exist, and drop legacy triggers.
        if not self._has_sections_char_len():
            self.conn.execute("ALTER TABLE sections ADD COLUMN char_len INTEGER NOT NULL DEFAULT 0")
            self._has_sec_char_len_cached = True
        self._ensure_advisory_artifact_column_and_index()
        for trig_name in ("chunks_ai", "chunks_ad", "chunks_au"):
            self.conn.execute(f"DROP TRIGGER IF EXISTS {trig_name}")
        self.conn.commit()

        # 2. Clear redundant documents.full_text or zlib-compress unique documents.full_text.
        last_doc_id = 0
        while True:
            doc_rows = cur.execute(
                """
                SELECT id, full_text
                FROM documents
                WHERE id > ? AND typeof(full_text) = 'text' AND full_text != ''
                ORDER BY id ASC
                LIMIT 5000
                """,
                (last_doc_id,),
            ).fetchall()
            if not doc_rows:
                break
            min_did, max_did = int(doc_rows[0][0]), int(doc_rows[-1][0])
            sec_by_doc: dict[int, list[str]] = {}
            for doc_id_s, sec_id_s, raw_sc in cur.execute(
                "SELECT doc_id, id, content FROM sections WHERE doc_id BETWEEN ? AND ? ORDER BY doc_id ASC, section_idx ASC",
                (min_did, max_did),
            ).fetchall():
                txt = self._resolve_section_content(int(sec_id_s), raw_sc)
                if txt:
                    sec_by_doc.setdefault(int(doc_id_s), []).append(txt)

            doc_updates: list[tuple[object, int]] = []
            for did_raw, raw_ft in doc_rows:
                did = int(did_raw)
                last_doc_id = did
                secs = sec_by_doc.get(did)
                if secs:
                    joined = "\n\n".join(secs)
                    if raw_ft.strip() == joined.strip() or len(raw_ft) <= len(joined) + 4:
                        doc_updates.append(("", did))
                        summary["full_text_cleared"] += 1
                        continue
                comp_ft = _compress_text(raw_ft)
                if isinstance(comp_ft, bytes):
                    doc_updates.append((comp_ft, did))
                    summary["full_text_compressed"] += 1
            if doc_updates:
                self.conn.executemany("UPDATE documents SET full_text = ? WHERE id = ?", doc_updates)
                self.conn.commit()

        # 3. Fill sections.char_len & deduplicate/compress sections.content.
        last_sec_id = 0
        while True:
            sec_rows = cur.execute(
                """
                SELECT id, content, char_len
                FROM sections
                WHERE id > ?
                ORDER BY id ASC
                LIMIT 5000
                """,
                (last_sec_id,),
            ).fetchall()
            if not sec_rows:
                break
            min_sid, max_sid = int(sec_rows[0][0]), int(sec_rows[-1][0])
            chunks_by_sec: dict[int, list[object]] = {}
            for ch_sid, ch_raw in cur.execute(
                "SELECT section_id, content FROM chunks WHERE section_id BETWEEN ? AND ? ORDER BY section_id ASC, id ASC",
                (min_sid, max_sid),
            ).fetchall():
                chunks_by_sec.setdefault(int(ch_sid), []).append(ch_raw)

            sec_updates: list[tuple[object, int, int]] = []
            for sid_raw, raw_sc, cur_clen in sec_rows:
                sid = int(sid_raw)
                last_sec_id = sid
                ch_list = chunks_by_sec.get(sid, [])
                sec_txt = _decompress_text(raw_sc)
                if not sec_txt and ch_list:
                    sec_txt = _decompress_text(ch_list[0])
                true_len = len(sec_txt)

                if len(ch_list) == 1 and sec_txt == _decompress_text(ch_list[0]):
                    target_sc: str | bytes = ""
                else:
                    target_sc = _compress_text(sec_txt)

                content_changed = type(raw_sc) is not type(target_sc) or raw_sc != target_sc
                len_changed = int(cur_clen or 0) != true_len
                if content_changed or len_changed:
                    sec_updates.append((target_sc, true_len, sid))
                    if len_changed:
                        summary["sections_char_len_filled"] += 1
                    if content_changed:
                        if target_sc == "":
                            summary["sections_deduped"] += 1
                        elif isinstance(target_sc, bytes):
                            summary["sections_compressed"] += 1
            if sec_updates:
                self.conn.executemany(
                    "UPDATE sections SET content = ?, char_len = ? WHERE id = ?",
                    sec_updates,
                )
                self.conn.commit()

        # 4. Compress chunks.content & clear unused chunks.content_hash.
        last_chunk_id = 0
        while True:
            ch_rows = cur.execute(
                """
                SELECT id, content, content_hash
                FROM chunks
                WHERE id > ?
                ORDER BY id ASC
                LIMIT 5000
                """,
                (last_chunk_id,),
            ).fetchall()
            if not ch_rows:
                break
            ch_updates: list[tuple[object, str, int]] = []
            for cid_raw, raw_cc, cur_hash in ch_rows:
                cid = int(cid_raw)
                last_chunk_id = cid
                target_cc = _compress_text(raw_cc) if isinstance(raw_cc, str) else raw_cc
                cc_changed = type(raw_cc) is not type(target_cc) or raw_cc != target_cc
                hash_changed = bool(cur_hash)
                if cc_changed or hash_changed:
                    ch_updates.append((target_cc, "", cid))
                    if cc_changed and isinstance(target_cc, bytes):
                        summary["chunks_compressed"] += 1
                    if hash_changed:
                        summary["chunks_hash_cleared"] += 1
            if ch_updates:
                self.conn.executemany(
                    "UPDATE chunks SET content = ?, content_hash = ? WHERE id = ?",
                    ch_updates,
                )
                self.conn.commit()

        # 5. Migrate chunks_fts to content='', contentless_delete=1 if needed and rebuild in Python.
        fts_row = self.conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'chunks_fts'"
        ).fetchone()
        fts_sql = (fts_row["sql"] or "") if fts_row is not None else ""
        if fts_row is None or "-_.:/" in fts_sql or "contentless_delete=1" not in fts_sql.lower():
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute("DROP TABLE IF EXISTS chunks_fts_vocab")
                self.conn.execute("DROP TABLE IF EXISTS chunks_fts")
                self.conn.execute(
                    """
                    CREATE VIRTUAL TABLE chunks_fts USING fts5(
                        title,
                        breadcrumb,
                        tags,
                        cves,
                        content,
                        content='',
                        contentless_delete=1,
                        tokenize='porter unicode61 tokenchars ''-_'''
                    )
                    """
                )
                self.conn.execute(
                    "CREATE VIRTUAL TABLE chunks_fts_vocab USING fts5vocab(chunks_fts, row)"
                )
                rebuilt = self._rebuild_fts()
                self.conn.commit()
                summary["fts_migrated"] = True
                summary["fts_rebuilt_rows"] = rebuilt
            except BaseException:
                if self.conn.in_transaction:
                    self.conn.rollback()
                raise

        # 6. Drop redundant indexes & migrate cve_index / cve_epss to WITHOUT ROWID.
        for idx_name in ("idx_cve_lookup", "idx_documents_source", "idx_cve_epss_score"):
            exists_idx = self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?",
                (idx_name,),
            ).fetchone()
            if exists_idx is not None:
                self.conn.execute(f"DROP INDEX IF EXISTS {idx_name}")
                summary["indexes_dropped"] += 1

        cve_idx_row = self.conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'cve_index'"
        ).fetchone()
        if cve_idx_row is not None and "WITHOUT ROWID" not in (cve_idx_row["sql"] or "").upper():
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute("DROP INDEX IF EXISTS idx_cve_doc")
                self.conn.execute(
                    """
                    CREATE TABLE cve_index_new (
                        cve_id TEXT NOT NULL,
                        doc_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
                        source TEXT NOT NULL,
                        severity TEXT NOT NULL DEFAULT '',
                        is_kev INTEGER NOT NULL DEFAULT 0,
                        summary TEXT NOT NULL DEFAULT '',
                        PRIMARY KEY (cve_id, doc_id)
                    ) WITHOUT ROWID
                    """
                )
                self.conn.execute(
                    """
                    INSERT INTO cve_index_new(cve_id, doc_id, source, severity, is_kev, summary)
                    SELECT cve_id, doc_id, source, severity, is_kev, summary FROM cve_index
                    """
                )
                self.conn.execute("DROP TABLE cve_index")
                self.conn.execute("ALTER TABLE cve_index_new RENAME TO cve_index")
                self.conn.execute("CREATE INDEX idx_cve_doc ON cve_index(doc_id)")
                self.conn.commit()
                summary["without_rowid_migrated"].append("cve_index")
            except BaseException:
                if self.conn.in_transaction:
                    self.conn.rollback()
                raise

        epss_row = self.conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'cve_epss'"
        ).fetchone()
        if epss_row is not None and "WITHOUT ROWID" not in (epss_row["sql"] or "").upper():
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute(
                    """
                    CREATE TABLE cve_epss_new (
                        cve_id TEXT PRIMARY KEY,
                        epss REAL NOT NULL,
                        percentile REAL NOT NULL,
                        model_version TEXT NOT NULL DEFAULT '',
                        epss_date TEXT NOT NULL DEFAULT ''
                    ) WITHOUT ROWID
                    """
                )
                self.conn.execute(
                    """
                    INSERT INTO cve_epss_new(cve_id, epss, percentile, model_version, epss_date)
                    SELECT cve_id, epss, percentile, model_version, epss_date FROM cve_epss
                    """
                )
                self.conn.execute("DROP TABLE cve_epss")
                self.conn.execute("ALTER TABLE cve_epss_new RENAME TO cve_epss")
                self.conn.commit()
                summary["without_rowid_migrated"].append("cve_epss")
            except BaseException:
                if self.conn.in_transaction:
                    self.conn.rollback()
                raise

        # 7. Drain deleted_vectors if any and vector index exists.
        deleted_ids = self.get_deleted_vector_ids()
        if deleted_ids and self.vec_path.exists() and self.vec_path.stat().st_size > 0:
            vec_index = self.open_writable_vector_index()
            present_deleted = [cid for cid in deleted_ids if cid in vec_index]
            if present_deleted:
                vec_index.remove(np.asarray(present_deleted, dtype=np.uint64))
                self.save_vector_index_atomic(vec_index)
            self.clear_deleted_vector_ids(deleted_ids)
            summary["deleted_vectors_drained"] = len(deleted_ids)

        # 8. FTS5 optimize, PRAGMA optimize, WAL truncate, and optional page_size=16384 + VACUUM.
        cur.close()
        self.maintenance()
        if vacuum:
            cur_page = int(self.conn.execute("PRAGMA page_size").fetchone()[0])
            if cur_page != 16384:
                self.conn.execute("PRAGMA journal_mode = DELETE").fetchall()
                self.conn.execute("PRAGMA page_size = 16384")
                self.conn.execute("VACUUM")
                self.conn.execute("PRAGMA journal_mode = WAL").fetchall()
                # Reopen write connection so SQLite pager/mmap resets cleanly to the new 16KB page size.
                with self._conn_lock:
                    old_conn = self._write_conn
                    self._write_conn = None
                if old_conn is not None:
                    old_conn.close()
                self._write_conn = self._open_connection(read_only=False)
            else:
                self.conn.execute("VACUUM")
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
            summary["vacuumed"] = True

        with self._vec_lock:
            self._meta_cache = None
            self._stats_cache = None
            self._stats_cache_key = None
        self._vocab_missing_sig = None
        self._has_vocab = None
        return summary

    def read_section(
        self,
        doc_id: int,
        section_id: Optional[int] = None,
        max_chars: int = 4000,
        offset: int = 0,
    ) -> Optional[dict]:
        doc = self.conn.execute(
            "SELECT id, source, category, rel_path, title, url, tags, cves FROM documents WHERE id = ?",
            (doc_id,),
        ).fetchone()
        if doc is None:
            return None

        limit = max(500, min(int(max_chars or 4000), 6800))
        start = max(0, int(offset or 0))
        total_sections = int(
            self.conn.execute("SELECT COUNT(*) FROM sections WHERE doc_id = ?", (doc_id,)).fetchone()[0]
        )

        def _slice(text: str, off: int, lim: int) -> tuple[str, int, Optional[int], bool, bool]:
            total = len(text)
            if off >= total:
                return "", total, None, False, total > 0
            end = min(total, off + lim)
            chunk = text[off:end]
            trunc = end < total
            return chunk, total, (end if trunc else None), trunc, False

        def _load_outline(max_items: int) -> list[dict]:
            chars_expr = (
                "CASE WHEN char_len > 0 THEN char_len ELSE length(content) END AS chars"
                if self._has_sections_char_len()
                else "length(content) AS chars"
            )
            rows = self.conn.execute(
                f"SELECT id, section_idx, heading, breadcrumb, {chars_expr} FROM sections WHERE doc_id = ? ORDER BY section_idx ASC LIMIT ?",
                (doc_id, max_items),
            ).fetchall()
            return [
                {
                    "section_id": int(s["id"]),
                    "heading": s["heading"],
                    "breadcrumb": s["breadcrumb"],
                    "chars": int(s["chars"]),
                }
                for s in rows
            ]

        if section_id is not None:
            sec = self.conn.execute(
                "SELECT id, section_idx, heading, breadcrumb, content FROM sections WHERE id = ? AND doc_id = ?",
                (section_id, doc_id),
            ).fetchone()
            if sec is None:
                # Document exists, but section_id did not match — return a helpful
                # fallback with the document overview + section outline so agents
                # can pick a valid section_id without an extra search turn.
                chunk, total, next_off, truncated, eof = _slice(
                    self._load_document_text(int(doc["id"])), 0, min(limit, 4000)
                )
                return {
                    "doc_id": int(doc["id"]),
                    "section_id": None,
                    "section_not_found": int(section_id),
                    "source": doc["source"],
                    "category": doc["category"],
                    "title": doc["title"],
                    "path": doc["rel_path"],
                    "url": doc["url"],
                    "tags": doc["tags"],
                    "cves": doc["cves"],
                    "content": chunk,
                    "total_chars": total,
                    "offset": 0,
                    "next_offset": next_off,
                    "truncated": truncated,
                    "eof": eof,
                    "total_sections": total_sections,
                    "outline": _load_outline(25),
                }
            cur_idx = int(sec["section_idx"])
            prev_sec = None
            next_sec = None
            if total_sections > 1:
                for nb in self.conn.execute(
                    "SELECT id, section_idx, heading FROM sections WHERE doc_id = ? AND section_idx BETWEEN ? AND ? ORDER BY section_idx ASC",
                    (doc_id, max(0, cur_idx - 1), cur_idx + 1),
                ).fetchall():
                    nidx = int(nb["section_idx"])
                    info = {"section_id": int(nb["id"]), "heading": str(nb["heading"] or "")}
                    if nidx < cur_idx:
                        prev_sec = info
                    elif nidx > cur_idx:
                        next_sec = info
            sec_text = self._resolve_section_content(int(sec["id"]), sec["content"])
            chunk, total, next_off, truncated, eof = _slice(sec_text, start, limit)
            return {
                "doc_id": int(doc["id"]),
                "section_id": int(sec["id"]),
                "source": doc["source"],
                "category": doc["category"],
                "title": doc["title"],
                "breadcrumb": sec["breadcrumb"],
                "path": doc["rel_path"],
                "url": doc["url"],
                "tags": doc["tags"],
                "cves": doc["cves"],
                "content": chunk,
                "total_chars": total,
                "offset": start,
                "next_offset": next_off,
                "truncated": truncated,
                "eof": eof,
                "section_pos": cur_idx + 1,
                "total_sections": total_sections,
                "prev_section": prev_sec,
                "next_section": next_sec,
                "outline": [],
            }

        chunk, total, next_off, truncated, eof = _slice(
            self._load_document_text(int(doc["id"])), start, limit
        )
        return {
            "doc_id": int(doc["id"]),
            "source": doc["source"],
            "category": doc["category"],
            "title": doc["title"],
            "path": doc["rel_path"],
            "url": doc["url"],
            "tags": doc["tags"],
            "cves": doc["cves"],
            "content": chunk,
            "total_chars": total,
            "offset": start,
            "next_offset": next_off,
            "truncated": truncated,
            "eof": eof,
            "total_sections": total_sections,
            "outline": _load_outline(25),
        }

    def get_cve_badges(self, cve_ids: list[str]) -> dict[str, dict]:
        """Return batched {cve_id: {is_kev, epss}} for up to 32 CVE IDs via indexed PK/prefix lookups."""
        clean = [c.strip().upper() for c in cve_ids if c and c.strip()][:32]
        if not clean:
            return {}
        out: dict[str, dict] = {c: {"is_kev": False, "epss": None} for c in clean}
        ph = ",".join("?" for _ in clean)
        for r in self.conn.execute(
            f"SELECT DISTINCT cve_id FROM cve_index WHERE cve_id IN ({ph}) AND is_kev = 1",
            clean,
        ).fetchall():
            cid = str(r["cve_id"]).upper()
            if cid in out:
                out[cid]["is_kev"] = True
        if self._has_cve_epss_table():
            for r in self.conn.execute(
                f"SELECT cve_id, epss FROM cve_epss WHERE cve_id IN ({ph})",
                clean,
            ).fetchall():
                cid = str(r["cve_id"]).upper()
                if cid in out and r["epss"] is not None:
                    out[cid]["epss"] = float(r["epss"])
        return out

    def _query_cve_index_rows(
        self,
        advisory_id: str,
        limit: int,
        cat: Optional[str],
    ) -> list[sqlite3.Row]:
        where_cat = " AND d.category = ?" if cat else ""
        sql_params: list = [advisory_id]
        if cat:
            sql_params.append(cat)
        fetch_limit = max(int(limit or 6) * 4, 24)
        sql_params.append(fetch_limit)
        raw_rows = self.conn.execute(
            f"""
            SELECT ci.cve_id, ci.doc_id, ci.source, ci.severity, ci.is_kev, ci.summary,
                   d.category, d.title, d.rel_path, d.url, d.cves
            FROM cve_index ci
            JOIN documents d ON d.id = ci.doc_id
            WHERE ci.cve_id = ?{where_cat}
            ORDER BY ci.is_kev DESC,
                     CASE ci.source
                         WHEN 'cisa-kev' THEN 1
                         WHEN 'vulhub-pocs' THEN 2
                         WHEN 'nuclei' THEN 3
                         WHEN 'metasploit-docs' THEN 4
                         WHEN 'ghsa-advisories' THEN 5
                         WHEN 'osv-advisories' THEN 6
                         WHEN 'hackerone-disclosed' THEN 7
                         WHEN 'exploitdb' THEN 8
                         WHEN 'trickest-cve' THEN 9
                         WHEN 'poc-in-github' THEN 10
                         WHEN 'cvelist-v5' THEN 11
                         WHEN 'hacktricks' THEN 12
                         ELSE 13
                     END ASC,
                     ci.doc_id ASC
            LIMIT ?
            """,
            sql_params,
        ).fetchall()
        if len(raw_rows) <= limit:
            return raw_rows
        primary: list[sqlite3.Row] = []
        overflow: list[sqlite3.Row] = []
        seen_sources: set[str] = set()
        for r in raw_rows:
            src = str(r["source"] or "")
            if src not in seen_sources:
                seen_sources.add(src)
                primary.append(r)
            else:
                overflow.append(r)
        if len(primary) >= limit:
            return primary[:limit]
        return primary + overflow[: max(0, limit - len(primary))]

    def _query_cve_source_summary(self, advisory_id: str, cat: Optional[str]) -> tuple[int, dict[str, int]]:
        where_cat = " AND d.category = ?" if cat else ""
        sql_params: list = [advisory_id]
        if cat:
            sql_params.append(cat)
        join_docs = " JOIN documents d ON d.id = ci.doc_id" if cat else ""
        rows = self.conn.execute(
            f"SELECT ci.source, COUNT(*) AS cnt FROM cve_index ci{join_docs} WHERE ci.cve_id = ?{where_cat} GROUP BY ci.source ORDER BY cnt DESC",
            sql_params,
        ).fetchall()
        counts = {str(r["source"]): int(r["cnt"]) for r in rows}
        return sum(counts.values()), counts

    def _query_reverse_aliases(self, doc_ids: list[int], primary_id: str) -> list[str]:
        if not doc_ids:
            return []
        ph = ",".join("?" for _ in doc_ids)
        rows = self.conn.execute(
            f"SELECT DISTINCT cve_id FROM cve_index WHERE doc_id IN ({ph}) AND cve_id != ? AND cve_id NOT LIKE 'CVE-%' ORDER BY cve_id ASC LIMIT 12",
            [*doc_ids, primary_id],
        ).fetchall()
        aliases: list[str] = []
        for r in rows:
            cid = str(r["cve_id"] or "").upper()
            if cid and not CVE_RE.fullmatch(cid) and cid not in aliases:
                aliases.append(cid)
                if len(aliases) >= 6:
                    break
        return aliases

    def _query_cve_affected_packages(self, doc_ids: list[int]) -> list[dict]:
        if not doc_ids or not self._has_advisory_packages_table():
            return []
        # Strictly filter by indexed doc_id (idx_adv_pkg_doc) — never full-scan advisory_packages(cve_id).
        ph = ",".join("?" for _ in doc_ids)
        rows = self.conn.execute(
            f"""
            SELECT ecosystem, package_name, introduced, fixed, last_affected, severity
            FROM advisory_packages
            WHERE doc_id IN ({ph})
            ORDER BY id ASC
            LIMIT 30
            """,
            doc_ids,
        ).fetchall()
        seen: set[tuple[str, str, str, str, str]] = set()
        out: list[dict] = []
        for r in rows:
            key = (
                str(r["ecosystem"] or ""),
                str(r["package_name"] or ""),
                str(r["introduced"] or ""),
                str(r["fixed"] or ""),
                str(r["last_affected"] or ""),
            )
            if key in seen:
                continue
            seen.add(key)
            out.append(
                {
                    "ecosystem": key[0],
                    "package_name": key[1],
                    "introduced": key[2],
                    "fixed": key[3],
                    "last_affected": key[4],
                    "severity": str(r["severity"] or ""),
                }
            )
            if len(out) >= 12:
                break
        return out

    def _hydrate_index_rows(self, rows: list[sqlite3.Row], needle: str, seen_docs: set[int]) -> list[dict]:
        doc_ids = [int(r["doc_id"]) for r in rows if int(r["doc_id"]) not in seen_docs]
        first_sections: dict[int, tuple[sqlite3.Row, str]] = {}
        if doc_ids:
            placeholders = ",".join("?" for _ in doc_ids)
            fallback_rows: dict[int, sqlite3.Row] = {}
            for s in self.conn.execute(
                f"""
                SELECT doc_id, id, section_idx, breadcrumb, content
                FROM sections
                WHERE doc_id IN ({placeholders})
                ORDER BY doc_id ASC, section_idx ASC
                """,
                doc_ids,
            ).fetchall():
                did = int(s["doc_id"])
                if did in first_sections:
                    continue
                if int(s["section_idx"]) == 0 and did not in fallback_rows:
                    fallback_rows[did] = s
                bc_up = str(s["breadcrumb"] or "").upper()
                if needle in bc_up:
                    txt = self._resolve_section_content(int(s["id"]), s["content"])
                    first_sections[did] = (s, txt)
                    continue
                txt = self._resolve_section_content(int(s["id"]), s["content"])
                if needle in txt.upper():
                    first_sections[did] = (s, txt)

            for did in doc_ids:
                if did not in first_sections and did in fallback_rows:
                    s = fallback_rows[did]
                    txt = self._resolve_section_content(int(s["id"]), s["content"])
                    first_sections[did] = (s, txt)

        out: list[dict] = []
        for r in rows:
            did = int(r["doc_id"])
            if did in seen_docs:
                continue
            seen_docs.add(did)
            sec_pair = first_sections.get(did)
            sec = sec_pair[0] if sec_pair else None
            sec_txt = sec_pair[1] if sec_pair else ""
            out.append(
                {
                    "doc_id": did,
                    "section_id": int(sec["id"]) if sec else None,
                    "source": r["source"],
                    "category": r["category"],
                    "title": r["title"],
                    "severity": r["severity"],
                    "is_kev": bool(r["is_kev"]),
                    "summary": r["summary"],
                    "url": r["url"],
                    "excerpt": sec_txt[:650],
                }
            )
        return out

    def _has_cve_epss_table(self) -> bool:
        if getattr(self, "_has_epss_table_cached", False):
            return True
        row = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cve_epss'"
        ).fetchone()
        exists = row is not None
        if exists:
            self._has_epss_table_cached = True
        return exists

    def upsert_epss_rows(self, rows: Iterable[tuple[str, float, float, str, str]]) -> int:
        """Bulk insert or replace EPSS rows into cve_epss and invalidate caches."""
        if self.read_only:
            raise RuntimeError("upsert_epss_rows requires a writable KnowledgeStore")
        if not self.conn.in_transaction:
            self.conn.execute("BEGIN")
        count = 0
        batch: list[tuple[str, float, float, str, str]] = []
        for row in rows:
            batch.append((str(row[0]).strip().upper(), float(row[1]), float(row[2]), str(row[3] or ""), str(row[4] or "")))
            if len(batch) >= 5000:
                self.conn.executemany(
                    "INSERT OR REPLACE INTO cve_epss(cve_id, epss, percentile, model_version, epss_date) VALUES (?, ?, ?, ?, ?)",
                    batch,
                )
                count += len(batch)
                batch.clear()
        if batch:
            self.conn.executemany(
                "INSERT OR REPLACE INTO cve_epss(cve_id, epss, percentile, model_version, epss_date) VALUES (?, ?, ?, ?, ?)",
                batch,
            )
            count += len(batch)
        self.conn.commit()
        with self._vec_lock:
            self._meta_cache = None
            self._stats_cache = None
            self._stats_cache_key = None
        return count

    def get_epss(self, cve_id: str) -> Optional[dict]:
        """Look up EPSS score/percentile for a CVE ID when cve_epss exists."""
        if not cve_id or not self._has_cve_epss_table():
            return None
        row = self.conn.execute(
            "SELECT epss, percentile, model_version, epss_date FROM cve_epss WHERE cve_id = ?",
            (cve_id.strip().upper(),),
        ).fetchone()
        if not row:
            return None
        return {
            "score": float(row["epss"]),
            "percentile": float(row["percentile"]),
            "model_version": str(row["model_version"] or ""),
            "date": str(row["epss_date"] or ""),
        }

    def lookup_cve(self, cve_id: str, limit: int = 15, category: Optional[str] = None) -> dict:
        raw = (cve_id or "").strip().upper()
        cat = (category or "").strip().lower() or None

        is_alias_id = False
        m_exact_cve = CVE_RE.search(raw)
        if m_exact_cve:
            norm = m_exact_cve.group(0).upper()
        else:
            m_ghsa = GHSA_RE.search(raw)
            m_osv = None if m_ghsa else OSV_ID_RE.search(raw)
            if m_ghsa or m_osv:
                norm = (m_ghsa or m_osv).group(0).upper()
                is_alias_id = True
            else:
                m_cve = CVE_PARSE_RE.search(raw)
                if not m_cve:
                    return {
                        "cve_id": raw,
                        "is_kev": False,
                        "epss": None,
                        "match_count": 0,
                        "total_indexed": 0,
                        "source_counts": {},
                        "matches": [],
                        "linked_cves": [],
                        "linked_advisories": [],
                        "affected_packages": [],
                    }
                norm = f"CVE-{m_cve.group(1)}-{m_cve.group(2)}"

        seen_docs: set[int] = set()
        rows = list(self._query_cve_index_rows(norm, limit, cat))
        total_indexed, source_counts = self._query_cve_source_summary(norm, cat)

        linked_cves: list[str] = []
        if is_alias_id:
            for r in rows:
                if norm in str(r["title"] or "").upper():
                    for c in extract_cves(str(r["cves"] or "") + " " + str(r["title"] or "")):
                        if c not in linked_cves:
                            linked_cves.append(c)

        src_rank = {
            "cisa-kev": 1, "vulhub-pocs": 2, "nuclei": 3, "metasploit-docs": 4,
            "ghsa-advisories": 5, "osv-advisories": 6, "hackerone-disclosed": 7,
            "exploitdb": 8, "trickest-cve": 9, "poc-in-github": 10, "cvelist-v5": 11, "hacktricks": 12,
        }
        resolved_linked: set[str] = set()
        matches = self._hydrate_index_rows(rows, norm, seen_docs)
        if is_alias_id and linked_cves:
            hydrated_all = list(matches)
            for linked in linked_cves[:2]:
                resolved_linked.add(linked)
                linked_rows = self._query_cve_index_rows(linked, limit, cat)
                hydrated_all.extend(self._hydrate_index_rows(linked_rows, linked, seen_docs))
            hydrated_all.sort(key=lambda m: (0 if m["is_kev"] else 1, src_rank.get(str(m["source"] or ""), 13)))
            matches = hydrated_all[:limit]

        # Check FTS5 mentions not yet in cve_index (exact canonical CVE/GHSA/OSV token only;
        # this also covers pre-existing documents without a database rebuild).
        if len(matches) < limit:
            fts_hits = self.fts_search(norm, category=cat, limit=limit)
            cids = [cid for cid, _ in fts_hits]
            chunks = self.get_chunks_by_ids(cids)
            for cid in cids:
                ch = chunks.get(cid)
                if not ch or ch.doc_id in seen_docs:
                    continue
                haystack = f"{ch.cves} {ch.title} {ch.breadcrumb} {ch.content}".upper()
                if norm not in haystack:
                    continue
                seen_docs.add(ch.doc_id)
                if is_alias_id and norm in ch.title.upper():
                    for c in extract_cves(f"{ch.cves} {ch.title}"):
                        if c not in linked_cves:
                            linked_cves.append(c)
                matches.append(
                    {
                        "doc_id": ch.doc_id,
                        "section_id": ch.section_id,
                        "source": ch.source,
                        "category": ch.category,
                        "title": ch.title,
                        "severity": "",
                        "is_kev": False,
                        "summary": ch.breadcrumb,
                        "url": "",
                        "excerpt": ch.content[:650],
                    }
                )
                if len(matches) >= limit:
                    break

        # Cross-resolve any newly discovered linked CVEs from FTS5 fallback (even if FTS5
        # filled `limit` slots) so KEV/Vulhub/Nuclei records outrank casual mentions.
        if is_alias_id and linked_cves:
            added_linked = False
            for linked in linked_cves[:2]:
                if linked in resolved_linked:
                    continue
                resolved_linked.add(linked)
                linked_rows = self._query_cve_index_rows(linked, limit, cat)
                if linked_rows:
                    matches.extend(self._hydrate_index_rows(linked_rows, linked, seen_docs))
                    added_linked = True
            if added_linked:
                matches.sort(key=lambda m: (0 if m["is_kev"] else 1, src_rank.get(str(m["source"] or ""), 13)))
                matches = matches[:limit]

        epss = self.get_epss(norm) if not is_alias_id else (self.get_epss(linked_cves[0]) if linked_cves else None)
        matched_doc_ids = [int(m["doc_id"]) for m in matches if m.get("doc_id")]
        linked_advisories = self._query_reverse_aliases(matched_doc_ids, norm) if not is_alias_id else []
        affected_packages = self._query_cve_affected_packages(matched_doc_ids)
        return {
            "cve_id": norm,
            "is_kev": any(m["is_kev"] for m in matches),
            "epss": epss,
            "match_count": len(matches),
            "total_indexed": max(total_indexed, len(matches)),
            "source_counts": source_counts,
            "matches": matches,
            "linked_cves": linked_cves,
            "linked_advisories": linked_advisories,
            "affected_packages": affected_packages,
        }

    def _has_advisory_packages_table(self) -> bool:
        if getattr(self, "_has_pkg_table_cached", False):
            return True
        row = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'advisory_packages'"
        ).fetchone()
        exists = row is not None
        if exists:
            self._has_pkg_table_cached = True
        return exists

    def _has_advisory_artifact_index(self) -> bool:
        if getattr(self, "_has_pkg_artifact_idx_cached", False):
            return True
        exists = (
            self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_adv_pkg_artifact'"
            ).fetchone()
            is not None
        )
        if exists:
            self._has_pkg_artifact_idx_cached = True
        return exists

    def _ensure_advisory_artifact_column_and_index(self, batch_size: int = 5000) -> int:
        """Add advisory_packages.artifact_norm, backfill namespaced rows, and create its partial index."""
        cols = {
            str(r["name"])
            for r in self.conn.execute("PRAGMA table_info(advisory_packages)").fetchall()
        }
        if "artifact_norm" not in cols:
            self.conn.execute(
                "ALTER TABLE advisory_packages ADD COLUMN artifact_norm TEXT NOT NULL DEFAULT ''"
            )
        has_idx = (
            self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_adv_pkg_artifact'"
            ).fetchone()
            is not None
        )
        updated = 0
        if not has_idx:
            last_id = 0
            while True:
                rows = self.conn.execute(
                    """
                    SELECT id, package_norm
                    FROM advisory_packages
                    WHERE id > ? AND artifact_norm = ''
                      AND (INSTR(package_norm, ':') > 0 OR INSTR(package_norm, '/') > 0)
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (last_id, batch_size),
                ).fetchall()
                if not rows:
                    break
                updates: list[tuple[str, int]] = []
                for r in rows:
                    rid = int(r["id"])
                    last_id = rid
                    art = extract_package_artifact(str(r["package_norm"] or ""))
                    if art:
                        updates.append((art, rid))
                if updates:
                    self.conn.executemany(
                        "UPDATE advisory_packages SET artifact_norm = ? WHERE id = ?",
                        updates,
                    )
                    updated += len(updates)
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_adv_pkg_artifact "
                "ON advisory_packages(artifact_norm, ecosystem) WHERE artifact_norm != ''"
            )
        self._has_pkg_artifact_idx_cached = True
        return updated

    def backfill_advisory_packages(self, batch_size: int = 1000) -> int:
        """Populate advisory_packages offline from existing ghsa-advisories documents.

        Idempotent: skips documents that already have rows in advisory_packages.
        Returns the total number of advisory_packages rows inserted.
        """
        if self.read_only:
            raise RuntimeError("backfill_advisory_packages requires a writable KnowledgeStore")
        inserted = 0
        last_id = 0
        while True:
            docs = self.conn.execute(
                """
                SELECT d.id, d.title, d.cves, d.full_text
                FROM documents d
                WHERE d.source = 'ghsa-advisories'
                  AND d.id > ?
                  AND NOT EXISTS (
                      SELECT 1 FROM advisory_packages ap WHERE ap.doc_id = d.id
                  )
                ORDER BY d.id ASC
                LIMIT ?
                """,
                (last_id, batch_size),
            ).fetchall()
            if not docs:
                break
            to_insert: list[tuple] = []
            for d in docs:
                doc_id = int(d["id"])
                last_id = doc_id
                doc_text = _decompress_text(d["full_text"]) or self._load_document_text(doc_id)
                parsed_rows = parse_ghsa_affected_markdown(
                    doc_text, d["title"], d["cves"]
                )
                for adv_id, cve_id, eco, pkg_name, intro, fix, last_aff, sev, summ in parsed_rows:
                    p_norm = normalize_package(pkg_name)
                    if not p_norm:
                        continue
                    to_insert.append(
                        (
                            doc_id,
                            adv_id,
                            cve_id,
                            eco,
                            pkg_name,
                            p_norm,
                            extract_package_artifact(p_norm),
                            intro,
                            fix,
                            last_aff,
                            sev,
                            summ,
                        )
                    )
            if to_insert:
                self.conn.executemany(
                    """
                    INSERT INTO advisory_packages(
                        doc_id, advisory_id, cve_id, ecosystem, package_name, package_norm, artifact_norm,
                        introduced, fixed, last_affected, severity, summary
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    to_insert,
                )
                self.conn.commit()
                inserted += len(to_insert)
        if inserted:
            with self._vec_lock:
                self._stats_cache = None
                self._stats_cache_key = None
        return inserted

    def check_package(
        self,
        package: str,
        version: str,
        ecosystem: Optional[str] = None,
        limit: int = 15,
    ) -> dict:
        """Deterministic SemVer/version check against advisory_packages."""
        pkg_raw = (package or "").strip()
        ver_raw = (version or "").strip()
        pkg_norm = normalize_package(pkg_raw)
        eco_norm = normalize_ecosystem(ecosystem or "")
        empty = {
            "package": pkg_raw,
            "version": ver_raw,
            "ecosystem": eco_norm,
            "vulnerable_count": 0,
            "patched_count": 0,
            "unparsed_count": 0,
            "cna_hint": False,
            "vulnerable": [],
            "unparsed": [],
        }
        if not pkg_norm or not self._has_advisory_packages_table():
            return empty

        eco_values = ecosystem_query_values(eco_norm)
        where_eco = ""
        params: list = [pkg_norm]
        if eco_values:
            eco_ph = ",".join("?" for _ in eco_values)
            where_eco = f" AND ap.ecosystem IN ({eco_ph})"
            params.extend(eco_values)

        has_epss = self._has_cve_epss_table()
        epss_select = "ce.epss AS epss, ce.percentile AS epss_percentile" if has_epss else "NULL AS epss, NULL AS epss_percentile"
        epss_join = "LEFT JOIN cve_epss ce ON ap.cve_id != '' AND ce.cve_id = ap.cve_id" if has_epss else ""

        rows = self.conn.execute(
            f"""
            SELECT ap.doc_id, ap.advisory_id, ap.cve_id, ap.ecosystem, ap.package_name,
                   ap.introduced, ap.fixed, ap.last_affected, ap.severity, ap.summary,
                   d.source, d.title, d.url,
                   EXISTS(
                       SELECT 1 FROM cve_index ci
                       WHERE ci.is_kev = 1 AND (ci.doc_id = ap.doc_id OR (ap.cve_id != '' AND ci.cve_id = ap.cve_id))
                   ) AS is_kev,
                   {epss_select}
            FROM advisory_packages ap
            JOIN documents d ON d.id = ap.doc_id
            {epss_join}
            WHERE ap.package_norm = ?{where_eco}
            """,
            params,
        ).fetchall()

        # Controlled suffix fallback for namespaced ecosystems (Maven group:artifact, Go github.com/org/repo, npm @scope/pkg)
        if not rows and ":" not in pkg_norm and "/" not in pkg_norm:
            if self._has_advisory_artifact_index():
                art_params: list = [pkg_norm]
                if eco_values:
                    art_params.extend(eco_values)
                rows = self.conn.execute(
                    f"""
                    SELECT ap.doc_id, ap.advisory_id, ap.cve_id, ap.ecosystem, ap.package_name,
                           ap.introduced, ap.fixed, ap.last_affected, ap.severity, ap.summary,
                           d.source, d.title, d.url,
                           EXISTS(
                               SELECT 1 FROM cve_index ci
                               WHERE ci.is_kev = 1 AND (ci.doc_id = ap.doc_id OR (ap.cve_id != '' AND ci.cve_id = ap.cve_id))
                           ) AS is_kev,
                           {epss_select}
                    FROM advisory_packages ap
                    JOIN documents d ON d.id = ap.doc_id
                    {epss_join}
                    WHERE ap.artifact_norm != '' AND ap.artifact_norm = ?{where_eco}
                    ORDER BY ap.id ASC
                    LIMIT 500
                    """,
                    art_params,
                ).fetchall()
            else:
                escaped_pkg = pkg_norm.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                like_params: list = [f"%:{escaped_pkg}", f"%/{escaped_pkg}"]
                if eco_values:
                    like_params.extend(eco_values)
                rows = self.conn.execute(
                    f"""
                    SELECT ap.doc_id, ap.advisory_id, ap.cve_id, ap.ecosystem, ap.package_name,
                           ap.introduced, ap.fixed, ap.last_affected, ap.severity, ap.summary,
                           d.source, d.title, d.url,
                           EXISTS(
                               SELECT 1 FROM cve_index ci
                               WHERE ci.is_kev = 1 AND (ci.doc_id = ap.doc_id OR (ap.cve_id != '' AND ci.cve_id = ap.cve_id))
                           ) AS is_kev,
                           {epss_select}
                    FROM advisory_packages ap
                    JOIN documents d ON d.id = ap.doc_id
                    {epss_join}
                    WHERE (ap.package_norm LIKE ? ESCAPE '\\' OR ap.package_norm LIKE ? ESCAPE '\\'){where_eco}
                    ORDER BY ap.id ASC
                    LIMIT 500
                    """,
                    like_params,
                ).fetchall()

        if not rows:
            if eco_values:
                has_cna = self.conn.execute(
                    "SELECT 1 FROM advisory_packages WHERE package_norm = ? AND ecosystem = 'cna' LIMIT 1",
                    (pkg_norm,),
                ).fetchone()
                if has_cna is not None:
                    empty["cna_hint"] = True
            return empty

        # Group intervals per (doc_id, advisory_id, ecosystem, normalized_package) so
        # multi-branch advisories produce one exact verdict per advisory and package.
        grouped: dict[tuple[int, str, str, str], list[sqlite3.Row]] = {}
        for r in rows:
            key = (
                int(r["doc_id"]),
                str(r["advisory_id"]),
                str(r["ecosystem"] or ""),
                normalize_package(str(r["package_name"] or "")),
            )
            grouped.setdefault(key, []).append(r)

        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        source_prec = {"ghsa-advisories": 3, "osv-advisories": 2, "cvelist-v5": 1}

        vuln_by_key: dict[tuple[str, str, str], dict] = {}
        patched_by_key: dict[tuple[str, str, str], tuple] = {}
        unparsed_by_key: dict[tuple[str, str, str], dict] = {}

        for (doc_id, adv_id, _, _), grp in grouped.items():
            matched_row = None
            unparsed_row = None
            any_false = False
            any_none = False
            for r in grp:
                verdict = (
                    version_in_range(ver_raw, r["introduced"], r["fixed"], r["last_affected"])
                    if ver_raw
                    else None
                )
                if verdict is True:
                    matched_row = r
                    break
                elif verdict is False:
                    any_false = True
                else:
                    any_none = True
                    if unparsed_row is None:
                        unparsed_row = r

            rep = matched_row or unparsed_row or grp[0]
            epss_val = float(rep["epss"]) if rep["epss"] is not None else None
            epss_pct = float(rep["epss_percentile"]) if rep["epss_percentile"] is not None else None
            canon_id = str(rep["cve_id"] or adv_id).strip().upper()
            dedup_key = (canon_id, str(rep["ecosystem"] or ""), normalize_package(str(rep["package_name"] or "")))
            prec = source_prec.get(str(rep["source"] or ""), 2)
            sev_val = sev_rank.get(str(rep["severity"] or "").lower(), 0)
            tie_key = (
                prec,
                1 if rep["is_kev"] else 0,
                1 if str(rep["fixed"] or "").strip() else 0,
                sev_val,
                epss_val or 0.0,
            )

            if matched_row is not None:
                m_yr = _ADVISORY_YEAR_RE.search(str(rep["cve_id"] or "") + " " + str(rep["advisory_id"] or "") + " " + str(rep["title"] or ""))
                yr = int(m_yr.group(1)) if m_yr else 0
                cand = {
                    "doc_id": doc_id,
                    "section_id": None,
                    "advisory_id": adv_id,
                    "cve_id": rep["cve_id"],
                    "ecosystem": rep["ecosystem"],
                    "package_name": rep["package_name"],
                    "introduced": rep["introduced"],
                    "fixed": rep["fixed"],
                    "last_affected": rep["last_affected"],
                    "severity": rep["severity"],
                    "is_kev": bool(rep["is_kev"]),
                    "epss": epss_val,
                    "epss_percentile": epss_pct,
                    "source": rep["source"],
                    "title": rep["title"],
                    "summary": rep["summary"],
                    "url": rep["url"],
                    "_prec": tie_key,
                    "_sort": (
                        1 if rep["is_kev"] else 0,
                        sev_val,
                        epss_val or 0.0,
                        yr,
                        adv_id,
                    ),
                }
                prev = vuln_by_key.get(dedup_key)
                if prev is None or tie_key > prev["_prec"]:
                    vuln_by_key[dedup_key] = cand
            elif any_false and not any_none:
                prev_p = patched_by_key.get(dedup_key)
                if prev_p is None or tie_key > prev_p:
                    patched_by_key[dedup_key] = tie_key
            else:
                cand_u = {
                    "doc_id": doc_id,
                    "section_id": None,
                    "advisory_id": adv_id,
                    "cve_id": rep["cve_id"],
                    "ecosystem": rep["ecosystem"],
                    "package_name": rep["package_name"],
                    "introduced": rep["introduced"],
                    "fixed": rep["fixed"],
                    "last_affected": rep["last_affected"],
                    "severity": rep["severity"],
                    "is_kev": bool(rep["is_kev"]),
                    "epss": epss_val,
                    "epss_percentile": epss_pct,
                    "summary": rep["summary"],
                    "_prec": tie_key,
                }
                prev_u = unparsed_by_key.get(dedup_key)
                if prev_u is None or tie_key > prev_u["_prec"]:
                    unparsed_by_key[dedup_key] = cand_u

        for dk, p_prec in patched_by_key.items():
            v_cand = vuln_by_key.get(dk)
            if v_cand is not None and p_prec > v_cand["_prec"]:
                vuln_by_key.pop(dk, None)
        for dk in set(vuln_by_key.keys()) | set(patched_by_key.keys()):
            unparsed_by_key.pop(dk, None)
        patched_count = len(set(patched_by_key.keys()) - vuln_by_key.keys())

        vulnerable = sorted(vuln_by_key.values(), key=lambda x: x["_sort"], reverse=True)
        for item in vulnerable:
            item.pop("_sort", None)
            item.pop("_prec", None)
        unparsed = sorted(
            unparsed_by_key.values(),
            key=lambda x: (
                1 if x["is_kev"] else 0,
                sev_rank.get(str(x["severity"] or "").lower(), 0),
                x["epss"] or 0.0,
                x["advisory_id"],
            ),
            reverse=True,
        )
        for item in unparsed:
            item.pop("_prec", None)

        vuln_top = vulnerable[:limit]
        unparsed_top = unparsed[:5]
        hydrate_ids = list(dict.fromkeys([x["doc_id"] for x in vuln_top] + [x["doc_id"] for x in unparsed_top]))
        if hydrate_ids:
            ph = ",".join("?" for _ in hydrate_ids)
            sec_map = {
                int(s["doc_id"]): int(s["id"])
                for s in self.conn.execute(
                    f"SELECT doc_id, id FROM sections WHERE doc_id IN ({ph}) AND section_idx = 0",
                    hydrate_ids,
                ).fetchall()
            }
            for item in vuln_top:
                item["section_id"] = sec_map.get(item["doc_id"])
            for item in unparsed_top:
                item["section_id"] = sec_map.get(item["doc_id"])

        vuln_cves = list(dict.fromkeys(str(x["cve_id"]).upper() for x in vuln_top if x.get("cve_id")))
        if vuln_cves:
            cph = ",".join("?" for _ in vuln_cves)
            src_priority = (
                "vulhub-pocs",
                "nuclei",
                "metasploit-docs",
                "exploitdb",
                "poc-in-github",
                "hackerone-disclosed",
            )
            src_order = {s: idx for idx, s in enumerate(src_priority)}
            ref_rows = self.conn.execute(
                f"""
                SELECT cve_id, GROUP_CONCAT(DISTINCT source) AS srcs
                FROM cve_index
                WHERE cve_id IN ({cph})
                  AND source IN ('vulhub-pocs','nuclei','metasploit-docs','exploitdb','poc-in-github','hackerone-disclosed')
                GROUP BY cve_id
                """,
                vuln_cves,
            ).fetchall()
            ref_map: dict[str, list[str]] = {}
            for rr in ref_rows:
                srcs = [s for s in str(rr["srcs"] or "").split(",") if s]
                srcs.sort(key=lambda s: src_order.get(s, 99))
                ref_map[str(rr["cve_id"]).upper()] = srcs
            for item in vuln_top:
                cid = str(item.get("cve_id") or "").upper()
                if cid and cid in ref_map:
                    item["actionable_refs"] = ref_map[cid]

        return {
            "package": pkg_raw,
            "version": ver_raw,
            "ecosystem": eco_norm,
            "vulnerable_count": len(vulnerable),
            "patched_count": patched_count,
            "unparsed_count": len(unparsed),
            "cna_hint": False,
            "vulnerable": vuln_top,
            "unparsed": unparsed_top,
        }

    def stats(self) -> dict:
        sig = self.cache_signature()
        with self._vec_lock:
            if self._stats_cache is not None and self._stats_cache_key == sig:
                return self._stats_cache

        sources = [
            {
                "source": r["source"],
                "phase": int(r["phase"]),
                "status": r["status"],
                "documents": int(r["doc_count"]),
                "chunks": int(r["chunk_count"]),
                "revision": r["revision"],
                "updated_at": int(r["updated_at"]),
                "error": r["error"],
            }
            for r in self.conn.execute(
                "SELECT * FROM ingestion_state ORDER BY phase ASC, source ASC"
            ).fetchall()
        ]
        categories = [
            {"category": r["category"], "documents": int(r["cnt"])}
            for r in self.conn.execute(
                "SELECT category, COUNT(*) AS cnt FROM documents GROUP BY category ORDER BY cnt DESC"
            ).fetchall()
        ]
        total_docs = sum(c["documents"] for c in categories)
        total_sections = int(self.conn.execute("SELECT COUNT(*) FROM sections").fetchone()[0])
        # All three counts use covering indexes (idx_chunks_doc, idx_chunks_meta_embedded,
        # idx_chunks_embedded), avoiding unindexed full-table scans on embedded=2 and
        # staying exact even when kb.usearch lags SQLite or ingestion is in flight.
        total_chunks = int(self.conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0])
        embedded_chunks = int(
            self.conn.execute("SELECT COUNT(*) FROM chunks WHERE embedded = 1").fetchone()[0]
        )
        pending_embed_chunks = int(
            self.conn.execute("SELECT COUNT(*) FROM chunks WHERE embedded = 0").fetchone()[0]
        )
        lexical_only_chunks = max(0, total_chunks - embedded_chunks - pending_embed_chunks)
        vec_idx = self.get_readonly_vector_index()
        vec_count = len(vec_idx) if vec_idx is not None else 0

        total_cves = int(
            self.conn.execute("SELECT COUNT(DISTINCT cve_id) FROM cve_index").fetchone()[0]
        )
        total_pkg_ranges = 0
        if self._has_advisory_packages_table():
            total_pkg_ranges = int(
                self.conn.execute("SELECT COUNT(*) FROM advisory_packages").fetchone()[0]
            )
        db_mb = round(self.db_path.stat().st_size / (1024 * 1024), 1) if self.db_path.exists() else 0.0
        vec_mb = round(self.vec_path.stat().st_size / (1024 * 1024), 1) if self.vec_path.exists() else 0.0

        result = {
            "data_dir": str(self.data_dir),
            "documents": total_docs,
            "sections": total_sections,
            "chunks": total_chunks,
            "embedded_chunks": embedded_chunks,
            "lexical_only_chunks": lexical_only_chunks,
            "pending_embed_chunks": pending_embed_chunks,
            "vector_index_entries": vec_count,
            "unique_cves": total_cves,
            "advisory_packages": total_pkg_ranges,
            "sqlite_mb": db_mb,
            "usearch_mb": vec_mb,
            "categories": categories,
            "sources": sources,
        }
        with self._vec_lock:
            self._stats_cache = result
            self._stats_cache_key = sig
        return result
