"""Unit & integration tests for ArtexV2 secrag hybrid RAG engine."""

from __future__ import annotations

import numpy as np
import pytest

from secrag.chunker import (
    chunk_markdown,
    parse_cve_v5_json,
    parse_mitre_stix,
    parse_nuclei_yaml,
    parse_poc_in_github_json,
    parse_sigma_yaml,
)
from secrag.retriever import HybridRetriever
from secrag.storage import KnowledgeStore, build_fts5_queries


class _DummyEmbedder:
    """Deterministic bag-of-keywords embedder for fast unit testing."""

    model_name = "dummy-test"

    def _encode_one(self, text: str) -> np.ndarray:
        vec = np.zeros(384, dtype=np.float32)
        low = text.lower()
        for word in low.split():
            h = abs(hash(word)) % 384
            vec[h] += 1.0
        norm = np.linalg.norm(vec)
        return vec / norm if norm > 0 else vec

    def embed_documents(self, texts, batch_size=32):
        return np.stack([self._encode_one(t) for t in texts], axis=0)

    def embed_query(self, query: str) -> np.ndarray:
        return self._encode_one(query)


def test_markdown_chunking_preserves_code_blocks():
    md = """---
title: SSRF Filter Bypass
---
# SSRF Filter Bypass

## IPv6 and Decimal Encoding
Use alternate IP encodings to bypass naive host allowlists.

```bash
# This comment must NOT be treated as a markdown heading
curl -s "http://2130706433/latest/meta-data/"
curl -s "http://[::ffff:169.254.169.254]/latest/meta-data/"
```

## Redirect Chains
Chain an open redirect to reach internal services.
"""
    sections = chunk_markdown(md, doc_title="SSRF Filter Bypass", root_breadcrumb="HackTricks > Web")
    assert len(sections) == 2
    assert "IPv6 and Decimal Encoding" in sections[0][1]
    assert "# This comment must NOT be treated as a markdown heading" in sections[0][2]
    assert "Redirect Chains" in sections[1][1]


def test_fts5_query_sanitizer_handles_special_chars():
    and_q, or_q = build_fts5_queries('CVE-2024-3094 OR (X-Forwarded-Host: "127.0.0.1") ^ *')
    assert "CVE-2024-3094" in and_q
    assert "X-Forwarded-Host" in and_q
    assert or_q != ""


def test_hybrid_search_and_cve_lookup(tmp_path):
    store = KnowledgeStore(data_dir=tmp_path)
    embedder = _DummyEmbedder()

    # 1. Insert HackTricks-style doc
    md = """# SSTI Jinja2 Bypass
## Bypassing Underscore Filters
When underscores are blocked in Jinja2 templates, use request.args or attr() filters:
```python
{{request|attr('application')|attr('\\x5f\\x5fglobals\\x5f\\x5f')}}
```
"""
    secs = chunk_markdown(md, doc_title="SSTI Jinja2 Bypass", root_breadcrumb="PayloadsAllTheThings > SSTI")
    _, cids1, _ = store.upsert_document(
        source="payloads",
        category="web",
        rel_path="ssti/jinja2.md",
        title="SSTI Jinja2 Bypass",
        url="",
        tags=["ssti", "jinja2", "waf-bypass"],
        cves=[],
        full_text=md,
        sections_with_chunks=secs,
    )

    # 2. Insert Nuclei CVE template
    nuclei_doc = parse_nuclei_yaml(
        """
id: CVE-2024-3094
info:
  name: XZ Utils Backdoor Detection
  severity: critical
  description: Malicious backdoor in xz-utils liblzma affecting OpenSSH.
  tags: cve,cve2024,ssh,backdoor
  classification:
    cve-id: CVE-2024-3094
""",
        "http/cves/2024/CVE-2024-3094.yaml",
    )
    assert nuclei_doc is not None
    _, cids2, _ = store.upsert_document(
        source="nuclei",
        category=nuclei_doc["category"],
        rel_path="http/cves/2024/CVE-2024-3094.yaml",
        title=nuclei_doc["title"],
        url=nuclei_doc["url"],
        tags=nuclei_doc["tags"],
        cves=nuclei_doc["cves"],
        full_text=nuclei_doc["full_text"],
        sections_with_chunks=nuclei_doc["sections"],
        cve_entries=nuclei_doc["cve_entries"],
    )
    store.conn.commit()

    # Build vector index
    vec_idx = store.open_writable_vector_index()
    for batch in store.iter_unembedded_chunks(batch_size=32):
        ids = [cid for cid, _ in batch]
        texts = [t for _, t in batch]
        vecs = embedder.embed_documents(texts)
        vec_idx.add(np.asarray(ids, dtype=np.uint64), vecs.astype(np.float16))
        store.mark_chunks_embedded(ids)
    store.save_vector_index_atomic(vec_idx)

    retriever = HybridRetriever(store=store, embedder=embedder, reranker=None)
    # Disable real reranker download in unit test
    retriever.reranker.enabled = False

    res = retriever.search("Jinja2 SSTI bypass underscores attr", category="web", top_k=3)
    assert res["mode"] == "hybrid"
    assert len(res["results"]) >= 1
    assert "Jinja2" in res["results"][0]["title"]

    # Parent section expansion
    sec = store.read_section(res["results"][0]["doc_id"], res["results"][0]["section_id"])
    assert sec is not None
    assert "request|attr" in sec["content"]

    # Direct CVE lookup
    cve_res = store.lookup_cve("cve-2024-3094")
    assert cve_res["cve_id"] == "CVE-2024-3094"
    assert cve_res["match_count"] == 1
    assert cve_res["matches"][0]["source"] == "nuclei"
    store.close()


def test_parse_mitre_and_cve_v5():
    stix = {
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Kerberoasting",
                "description": "Adversaries may abuse valid Kerberos TGS tickets.",
                "x_mitre_platforms": ["Windows"],
                "kill_chain_phases": [{"phase_name": "credential-access"}],
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "T1558.003", "url": "https://attack.mitre.org/techniques/T1558/003"}
                ],
            }
        ]
    }
    docs = parse_mitre_stix(stix, "enterprise")
    assert len(docs) == 1
    assert docs[0]["title"] == "T1558.003: Kerberoasting"

    cve = parse_cve_v5_json(
        {
            "cveMetadata": {"state": "PUBLISHED", "cveId": "CVE-2025-12345"},
            "containers": {
                "cna": {
                    "title": "Sample Auth Bypass",
                    "descriptions": [{"lang": "en", "value": "An authentication bypass vulnerability in Acme Gateway allows remote attackers to access admin endpoints."}],
                    "affected": [{"vendor": "Acme", "product": "Gateway"}],
                    "metrics": [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}],
                }
            },
        },
        "cves/2025/12xxx/CVE-2025-12345.json",
    )
    assert cve is not None
    assert cve["cves"] == ["CVE-2025-12345"]
    assert cve["cve_entries"][0][1] == "critical"
    assert cve["is_high_signal"] is True


def test_parse_sigma_poc_github_and_dual_tier_cve(tmp_path):
    sigma = parse_sigma_yaml(
        """
title: Suspicious Certutil Download
id: 1234-5678
status: stable
level: high
description: Detects certutil used to download remote payloads.
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection
tags:
  - attack.command_and_control
  - attack.t1105
""",
        "windows/process_creation/certutil.yml",
    )
    assert sigma is not None
    assert sigma["category"] == "detection"
    assert "T1105" in sigma["tags"]
    assert "certutil.exe" in sigma["full_text"]

    poc = parse_poc_in_github_json(
        "CVE-2024-3094",
        [
            {"full_name": "a/low", "html_url": "https://github.com/a/low", "stargazers_count": 5, "description": "test"},
            {"full_name": "b/top", "html_url": "https://github.com/b/top", "stargazers_count": 420, "description": "best poc"},
        ],
    )
    assert poc is not None
    assert poc["url"] == "https://github.com/b/top"
    assert "420★" in poc["full_text"]

    # Verify dual-tier lexical-only chunking (embedded=2 skipped by vector pass, found by lookup_cve + FTS5)
    store = KnowledgeStore(data_dir=tmp_path)
    low_cve = parse_cve_v5_json(
        {
            "cveMetadata": {"state": "PUBLISHED", "cveId": "CVE-2024-99999"},
            "containers": {
                "cna": {
                    "title": "Minor Info Leak in TinyWidget",
                    "descriptions": [{"lang": "en", "value": "A low severity information disclosure in TinyWidget allows reading version banners."}],
                    "metrics": [{"cvssV3_1": {"baseScore": 3.1, "baseSeverity": "LOW"}}],
                }
            },
        },
        "cves/2024/99xxx/CVE-2024-99999.json",
    )
    assert low_cve is not None and low_cve["is_high_signal"] is False
    store.upsert_document(
        source="cvelist-v5",
        category="cve",
        rel_path="cves/2024/99xxx/CVE-2024-99999.json",
        title=low_cve["title"],
        url=low_cve["url"],
        tags=low_cve["tags"],
        cves=low_cve["cves"],
        full_text=low_cve["full_text"],
        sections_with_chunks=low_cve["sections"],
        cve_entries=low_cve["cve_entries"],
        embed_chunks=False,
    )
    store.conn.commit()

    # Must NOT be queued for dense embedding
    assert list(store.iter_unembedded_chunks(batch_size=16)) == []
    # Must STILL be found by lookup_cve and FTS5
    res = store.lookup_cve("CVE-2024-99999")
    assert res["match_count"] == 1
    assert len(store.fts_search("TinyWidget version banners")) == 1
    st = store.stats()
    assert st["lexical_only_chunks"] == 1
    assert st["pending_embed_chunks"] == 0
    store.close()


def test_orphan_vector_removal_and_multithread_readonly(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    store = KnowledgeStore(data_dir=tmp_path)
    embedder = _DummyEmbedder()

    # Insert 2 docs: one in 'writeups', one in 'web'
    md1 = "# Initial Writeup\n## GraphQL IDOR\nOriginal text about graphql idor vulnerability."
    secs1 = chunk_markdown(md1, doc_title="Initial Writeup", root_breadcrumb="H1 > IDOR")
    _, cids1, _ = store.upsert_document(
        source="bugbounty-writeups",
        category="writeups",
        rel_path="h1/idor.md",
        title="Initial Writeup",
        url="",
        tags=["idor"],
        cves=[],
        full_text=md1,
        sections_with_chunks=secs1,
    )
    md2 = "# Web Doc\n## SQLi\nSome unrelated sql injection notes."
    secs2 = chunk_markdown(md2, doc_title="Web Doc", root_breadcrumb="HT > Web")
    _, cids2, _ = store.upsert_document(
        source="hacktricks",
        category="web",
        rel_path="web/sqli.md",
        title="Web Doc",
        url="",
        tags=["sqli"],
        cves=[],
        full_text=md2,
        sections_with_chunks=secs2,
    )
    store.conn.commit()

    # Embed initial chunks
    vec_idx = store.open_writable_vector_index()
    for batch in store.iter_unembedded_chunks(batch_size=32):
        ids = [cid for cid, _ in batch]
        vecs = embedder.embed_documents([t for _, t in batch])
        vec_idx.add(np.asarray(ids, dtype=np.uint64), vecs.astype(np.float16))
        store.mark_chunks_embedded(ids)
    store.save_vector_index_atomic(vec_idx)
    assert cids1[0] in store.get_readonly_vector_index()

    # Update doc1 -> old chunk ID must be recorded in deleted_vectors
    md1_v2 = "# Updated Writeup\n## GraphQL IDOR v2\nUpdated graphql idor bypass payload."
    secs1_v2 = chunk_markdown(md1_v2, doc_title="Updated Writeup", root_breadcrumb="H1 > IDOR")
    _, cids1_v2, removed = store.upsert_document(
        source="bugbounty-writeups",
        category="writeups",
        rel_path="h1/idor.md",
        title="Updated Writeup",
        url="",
        tags=["idor"],
        cves=[],
        full_text=md1_v2,
        sections_with_chunks=secs1_v2,
    )
    store.conn.commit()
    assert removed == cids1
    assert store.get_deleted_vector_ids() == cids1

    # Simulate run_embedding_pass cleanup + add
    vec_idx = store.open_writable_vector_index()
    del_ids = store.get_deleted_vector_ids()
    vec_idx.remove(np.asarray(del_ids, dtype=np.uint64))
    for batch in store.iter_unembedded_chunks(batch_size=32):
        ids = [cid for cid, _ in batch]
        vecs = embedder.embed_documents([t for _, t in batch])
        vec_idx.add(np.asarray(ids, dtype=np.uint64), vecs.astype(np.float16))
        store.mark_chunks_embedded(ids)
    store.save_vector_index_atomic(vec_idx)
    store.clear_deleted_vector_ids(del_ids)

    assert store.get_deleted_vector_ids() == []
    ro_idx = store.get_readonly_vector_index()
    assert cids1[0] not in ro_idx
    assert cids1_v2[0] in ro_idx
    store.close()

    # Concurrent read-only queries across 8 threads
    ro_store = KnowledgeStore(data_dir=tmp_path, read_only=True)
    qv = embedder.embed_query("graphql idor bypass")

    def worker(_i):
        fts = ro_store.fts_search("graphql idor", category="writeups", limit=5)
        vec = ro_store.vector_search(qv, category="writeups", limit=5)
        assert len(fts) == 1 and fts[0][0] == cids1_v2[0]
        assert len(vec) == 1 and vec[0][0] == cids1_v2[0]
        return True

    with ThreadPoolExecutor(max_workers=8) as ex:
        assert all(ex.map(worker, range(32)))
    ro_store.close()


def test_mcp_tools_declare_readonly_annotations():
    import asyncio
    from secrag.server import mcp

    tools = asyncio.run(mcp.list_tools())
    names = {t.name for t in tools}
    assert {"kb_search", "kb_read_section", "kb_lookup_cve", "kb_stats"} <= names
    for t in tools:
        assert t.annotations is not None, f"tool {t.name} missing annotations"
        dumped = t.annotations.model_dump(by_alias=True)
        assert dumped.get("readOnlyHint") is True, f"tool {t.name} missing readOnlyHint=True: {dumped}"


def test_retriever_lru_cache_and_missing_section_fallback(tmp_path):
    store = KnowledgeStore(data_dir=tmp_path)
    embedder = _DummyEmbedder()

    md = "# Redis Security\n## Lua Sandbox Escape\nUse eval script bypass on port 6379."
    secs = chunk_markdown(md, doc_title="Redis Security", root_breadcrumb="HackTricks > Redis")
    doc_id, _, _ = store.upsert_document(
        source="hacktricks",
        category="network",
        rel_path="redis.md",
        title="Redis Security",
        url="",
        tags=["redis", "lua"],
        cves=[],
        full_text=md,
        sections_with_chunks=secs,
    )
    store.conn.commit()

    retriever = HybridRetriever(store=store, embedder=embedder, reranker=None)
    retriever.reranker.enabled = False

    first = retriever.search("Redis Lua sandbox escape", category="network", top_k=3)
    assert len(first["results"]) == 1
    assert not first.get("cached")

    second = retriever.search("Redis Lua sandbox escape", category="network", top_k=3)
    assert second.get("cached") is True
    assert second["results"] == first["results"]

    # Missing section_id on an existing doc_id falls back to overview + outline
    fallback = store.read_section(doc_id, section_id=999999)
    assert fallback is not None
    assert fallback["section_not_found"] == 999999
    assert len(fallback["outline"]) >= 1
    store.close()


def test_server_cold_get_retriever_does_not_deadlock(tmp_path, monkeypatch):
    """Regression test: calling _get_retriever() when _store is None used to
    deadlock on a non-reentrant threading.Lock when kb_search was the first
    tool invoked on a fresh secrag-mcp process, and bootstrapping an empty DB
    must still yield a read-only multi-thread-safe store."""
    from concurrent.futures import ThreadPoolExecutor
    import secrag.server as srv

    monkeypatch.setenv("SECRAG_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(srv, "_store", None)
    monkeypatch.setattr(srv, "_retriever", None)
    retr = srv._get_retriever()
    assert retr is not None
    assert srv._store is not None
    assert srv._store.read_only is True

    # Calling stats() across multiple worker threads must not raise sqlite3.ProgrammingError
    with ThreadPoolExecutor(max_workers=4) as ex:
        counts = list(ex.map(lambda _: srv._store.stats()["documents"], range(8)))
    assert counts == [0] * 8

    # Empty/invalid CVE lookup returns empty cleanly instead of scanning for "CVE-"
    assert srv._store.lookup_cve("")["match_count"] == 0
    assert srv._store.lookup_cve("   ")["match_count"] == 0

    srv._store.close()
    monkeypatch.setattr(srv, "_store", None)
    monkeypatch.setattr(srv, "_retriever", None)


def test_pre_rerank_diversity_prevents_single_doc_starvation(tmp_path):
    """A long document with many matching chunks must not crowd out other
    documents before rerank_k slicing."""
    store = KnowledgeStore(data_dir=tmp_path)
    embedder = _DummyEmbedder()

    # 1 giant doc with 12 SSTI sections
    big_sections = [
        (f"SSTI Section {i}", f"HackTricks > SSTI > Sec {i}", f"jinja2 ssti filter bypass technique {i}", [f"jinja2 ssti filter bypass technique {i}"])
        for i in range(12)
    ]
    store.upsert_document(
        source="hacktricks",
        category="web",
        rel_path="ssti-big.md",
        title="Big SSTI Guide",
        url="",
        tags=["ssti"],
        cves=[],
        full_text="jinja2 ssti filter bypass",
        sections_with_chunks=big_sections,
    )
    # 3 distinct smaller docs also matching
    for j in range(3):
        store.upsert_document(
            source="payloads",
            category="web",
            rel_path=f"ssti-alt-{j}.md",
            title=f"Alt SSTI {j}",
            url="",
            tags=["ssti"],
            cves=[],
            full_text=f"jinja2 ssti filter bypass alt {j}",
            sections_with_chunks=[(f"Alt {j}", f"Payloads > Alt {j}", f"jinja2 ssti filter bypass alt {j}", [f"jinja2 ssti filter bypass alt {j}"])],
        )
    store.conn.commit()

    retriever = HybridRetriever(store=store, embedder=embedder, reranker=None)
    retriever.reranker.enabled = False
    res = retriever.search("jinja2 ssti filter bypass", category="web", top_k=5, max_per_doc=2)
    assert len(res["results"]) == 5
    doc_ids = {r["doc_id"] for r in res["results"]}
    assert len(doc_ids) == 4
    store.close()


def test_strip_frontmatter_dotdotdot_and_eof_delimiters():
    from secrag.chunker import strip_frontmatter

    gtfo = "---\nfunctions:\n  shell:\n    - code: /bin/sh\n...\n"
    meta, body = strip_frontmatter(gtfo)
    assert isinstance(meta, dict) and "functions" in meta
    assert body == ""

    wad_eof = "---\ndescription: Dump hashes\ncommand: secretsdump.py\n---"
    meta2, body2 = strip_frontmatter(wad_eof)
    assert meta2.get("command") == "secretsdump.py"
    assert body2 == ""


def test_fts5_paths_dotfiles_punctuation_and_porter_df(tmp_path):
    store = KnowledgeStore(data_dir=tmp_path)
    docs = [
        ("p1.md", "T1003.001: OS Credential Dumping", "Read /etc/passwd and .git/config and .htaccess files."),
        ("p2.md", "CVE-2024-3094: XZ Backdoor", "Authentication authorization vulnerability exploitation escalation configuration."),
        ("p3.md", "GraphQL Auth", "Authorization and authentication vulnerability in GraphQL endpoint."),
    ]
    for rel, title, text in docs:
        store.upsert_document(
            source="hacktricks",
            category="web",
            rel_path=rel,
            title=title,
            url="",
            tags=["web"],
            cves=[],
            full_text=text,
            sections_with_chunks=[(title, f"HT > {title}", text, [text])],
        )
    store.conn.commit()

    assert len(store.fts_search(".git/config")) == 1
    assert len(store.fts_search("/etc/passwd")) == 1
    assert len(store.fts_search(".htaccess")) == 1
    assert len(store.fts_search("T1003.001")) == 1
    assert len(store.fts_search("CVE-2024-3094")) == 1

    # Porter-stemmed long words must resolve to true doc freq (>= 2), not 0.
    assert store._token_doc_freq("authorization") == 2
    assert store._token_doc_freq("authentication") == 2
    assert store._token_doc_freq("vulnerability") == 2
    assert store._token_doc_freq("configuration") == 1
    assert store._token_doc_freq("escalation") == 1
    assert store._token_doc_freq("exploitation") == 1

    # Verify legacy SQL triggers do NOT exist (chunks_fts is Python-maintained contentless)
    # and mark_chunks_embedded preserves FTS5 hits cleanly.
    trig_rows = store.conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'trigger' AND name IN ('chunks_ai', 'chunks_ad', 'chunks_au')"
    ).fetchall()
    assert trig_rows == []
    cids = [int(r[0]) for r in store.conn.execute("SELECT id FROM chunks").fetchall()]
    store.mark_chunks_embedded(cids)
    assert len(store.fts_search(".git/config")) == 1
    assert len(store.fts_search("CVE-2024-3094")) == 1
    store.close()


def test_vector_search_handles_tuple_with_missing_keys(tmp_path):
    store = KnowledgeStore(data_dir=tmp_path)
    embedder = _DummyEmbedder()
    cids = []
    for i in range(3):
        _, ids, _ = store.upsert_document(
            source="hacktricks",
            category="web",
            rel_path=f"doc{i}.md",
            title=f"Doc {i}",
            url="",
            tags=["web"],
            cves=[],
            full_text=f"ssrf bypass technique {i}",
            sections_with_chunks=[(f"Doc {i}", f"HT > {i}", f"ssrf bypass technique {i}", [f"ssrf bypass technique {i}"])],
        )
        cids.extend(ids)
    store.conn.commit()

    # Mark all 3 embedded in SQLite, but only persist 2 of them in USearch (simulating partial/concurrent state).
    vec_idx = store.open_writable_vector_index()
    vecs = embedder.embed_documents(["ssrf bypass technique 0", "ssrf bypass technique 2"])
    vec_idx.add(np.asarray([cids[0], cids[2]], dtype=np.uint64), vecs.astype(np.float16))
    store.save_vector_index_atomic(vec_idx)
    store.mark_chunks_embedded(cids)

    qv = embedder.embed_query("ssrf bypass technique 0")
    hits = store.vector_search(qv, category="web", limit=5)
    hit_ids = {cid for cid, _ in hits}
    assert cids[0] in hit_ids and cids[2] in hit_ids and cids[1] not in hit_ids
    store.close()


def test_embedding_pass_atomic_checkpoint_and_resume_duplicate_guard(tmp_path, monkeypatch):
    import secrag.ingest as ing

    store = KnowledgeStore(data_dir=tmp_path)
    for i in range(4):
        store.upsert_document(
            source="hacktricks",
            category="web",
            rel_path=f"e{i}.md",
            title=f"E{i}",
            url="",
            tags=["web"],
            cves=[],
            full_text=f"payload technique {i}",
            sections_with_chunks=[(f"E{i}", f"HT > E{i}", f"payload technique {i}", [f"payload technique {i}"])],
        )
    store.conn.commit()

    dummy = _DummyEmbedder()
    dummy._ensure_mps = lambda: False
    monkeypatch.setattr(ing, "LocalEmbedder", lambda prefer_mps=True: dummy)

    # Pre-add chunk 1 to kb.usearch WITHOUT marking it embedded=1 in SQLite (simulates crash after save, before commit).
    vec_idx = store.open_writable_vector_index()
    v1 = dummy.embed_documents(["payload technique 0"])
    vec_idx.add(np.asarray([1], dtype=np.uint64), v1.astype(np.float16))
    store.save_vector_index_atomic(vec_idx)

    # Resuming run_embedding_pass must NOT raise Duplicate keys RuntimeError and must embed remaining 3.
    done = ing.run_embedding_pass(store, batch_size=2, checkpoint_every=2)
    assert done == 3
    pending = store.conn.execute("SELECT COUNT(*) FROM chunks WHERE embedded = 0").fetchone()[0]
    assert pending == 0
    store.close()


def test_streamable_http_main_does_not_crash_on_mcp_v2_settings(monkeypatch):
    import sys
    import secrag.server as srv

    called = {}
    monkeypatch.setattr(srv, "_start_background_warmup", lambda: None)
    monkeypatch.setattr(srv.mcp, "run", lambda **kwargs: called.update(kwargs))
    monkeypatch.setattr(sys, "argv", ["secrag-mcp", "--transport", "streamable-http", "--host", "127.0.0.1", "--port", "8099"])
    srv.main()
    assert called.get("transport") == "streamable-http"
    assert called.get("host") == "127.0.0.1"
    assert called.get("port") == 8099


def test_meta_cache_refreshes_when_marked_embedded_without_vec_rewrite(tmp_path):
    store = KnowledgeStore(data_dir=tmp_path)
    embedder = _DummyEmbedder()
    _, cids, _ = store.upsert_document(
        source="hacktricks",
        category="web",
        rel_path="race.md",
        title="Race Test",
        url="",
        tags=["web"],
        cves=[],
        full_text="prototype pollution __proto__ gadget",
        sections_with_chunks=[("Race Test", "HT > Race Test", "prototype pollution __proto__ gadget", ["prototype pollution __proto__ gadget"])],
    )
    store.conn.commit()

    # Save kb.usearch BEFORE mark_chunks_embedded (matches run_embedding_pass order).
    vec_idx = store.open_writable_vector_index()
    vecs = embedder.embed_documents(["prototype pollution __proto__ gadget"])
    vec_idx.add(np.asarray(cids, dtype=np.uint64), vecs.astype(np.float16))
    store.save_vector_index_atomic(vec_idx)

    # Concurrent read-only reader warms _meta_cache BEFORE SQLite marks embedded=1.
    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    qv = embedder.embed_query("prototype pollution")
    assert ro.vector_search(qv, category="web", limit=5) == []

    # Now writer commits embedded=1 WITHOUT rewriting kb.usearch.
    store.mark_chunks_embedded(cids)
    hits = ro.vector_search(qv, category="web", limit=5)
    assert [cid for cid, _ in hits] == cids
    ro.close()
    store.close()


def test_readonly_worker_thread_connections_reaped_on_exit(tmp_path):
    import gc
    import threading

    w = KnowledgeStore(data_dir=tmp_path)
    w.close()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)

    def _worker():
        ro.conn.execute("SELECT 1").fetchone()

    threads = [threading.Thread(target=_worker) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    del t
    threads.clear()
    gc.collect()

    with ro._conn_lock:
        leaked = len(ro._ro_conns)
    assert leaked == 0, f"expected 0 leaked read-only connections after worker exit, got {leaked}"
    ro.close()


def test_fts5_leading_underscore_and_dash_tokens(tmp_path):
    from secrag.storage import extract_fts5_tokens

    toks = extract_fts5_tokens("__proto__ __class__ -exec --no-sandbox --- ___")
    assert "__proto__" in toks
    assert "__class__" in toks
    assert "-exec" in toks
    assert "--no-sandbox" in toks
    assert "---" not in toks
    assert "___" not in toks

    store = KnowledgeStore(data_dir=tmp_path)
    store.upsert_document(
        source="payloads",
        category="web",
        rel_path="proto.md",
        title="Prototype Pollution & SSTI",
        url="",
        tags=["web"],
        cves=[],
        full_text="Exploit __proto__ and __class__.__subclasses__ and find -exec /bin/sh --no-sandbox",
        sections_with_chunks=[(
            "Proto",
            "Payloads > Proto",
            "Exploit __proto__ and __class__.__subclasses__ and find -exec /bin/sh --no-sandbox",
            ["Exploit __proto__ and __class__.__subclasses__ and find -exec /bin/sh --no-sandbox"],
        )],
    )
    store.conn.commit()

    assert len(store.fts_search("__proto__")) == 1
    assert len(store.fts_search("__class__")) == 1
    assert len(store.fts_search("-exec")) == 1
    assert len(store.fts_search("--no-sandbox")) == 1
    store.close()


def test_gtfobins_v2_schema_contexts_aliases_and_ld_so(tmp_path, monkeypatch):
    import secrag.ingest as ing

    src_dir = tmp_path / "src"
    gtfo_dir = src_dir / "gtfobins" / "_gtfobins"
    gtfo_dir.mkdir(parents=True)
    (src_dir / "lolbas" / "yml").mkdir(parents=True)

    (gtfo_dir / "bash").write_text(
        "---\nfunctions:\n  shell:\n  - code: bash\n    comment: Spawns a shell.\n    contexts:\n      sudo:\n      suid:\n        code: bash -p\n      capabilities:\n        list:\n        - CAP_SETUID\n...\n",
        encoding="utf-8",
    )
    (gtfo_dir / "mawk").write_text(
        "---\nfunctions:\n  shell:\n  - code: mawk 'BEGIN {system(\"/bin/sh\")}'\n    contexts:\n      sudo:\n...\n",
        encoding="utf-8",
    )
    (gtfo_dir / "awk").write_text("---\nalias: mawk\n...\n", encoding="utf-8")
    (gtfo_dir / "ld.so").write_text(
        "---\ncomment: Linux dynamic linker.\nfunctions:\n  shell:\n  - code: /lib/ld.so /bin/sh\n    contexts:\n      suid:\n        code: /lib/ld.so /bin/sh -p\n...\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(ing, "_git_sync", lambda url, dest: "test-rev")
    store = KnowledgeStore(data_dir=tmp_path / "db")
    ing.ingest_privesc_bins(store, src_dir)

    docs = {
        r["rel_path"]: {
            "id": int(r["id"]),
            "title": r["title"],
            "url": r["url"],
            "tags": r["tags"],
            "full_text": store._load_document_text(int(r["id"])),
        }
        for r in store.conn.execute("SELECT id, rel_path, title, url, tags FROM documents").fetchall()
    }
    assert "gtfobins/bash" in docs
    assert "bash -p" in docs["gtfobins/bash"]["full_text"]
    assert "CAP_SETUID" in docs["gtfobins/bash"]["full_text"]
    assert "suid" in docs["gtfobins/bash"]["tags"]
    assert "Spawns a shell." in docs["gtfobins/bash"]["full_text"]

    assert "gtfobins/awk" in docs
    assert "mawk" in docs["gtfobins/awk"]["full_text"]

    assert "gtfobins/ld.so" in docs
    assert docs["gtfobins/ld.so"]["title"] == "GTFOBins: ld.so"
    assert docs["gtfobins/ld.so"]["url"].endswith("/gtfobins/ld.so/")
    assert "Linux dynamic linker." in docs["gtfobins/ld.so"]["full_text"]
    store.close()


def test_lookup_cve_selects_matching_subsection(tmp_path):
    store = KnowledgeStore(data_dir=tmp_path)
    store.upsert_document(
        source="payloads",
        category="web",
        rel_path="python-deser.md",
        title="Python Deserialization",
        url="",
        tags=["web"],
        cves=["CVE-2019-20477"],
        full_text="Intro text\n## PyYAML\nCVE-2019-20477 allows arbitrary code execution via yaml.load.",
        sections_with_chunks=[
            ("Overview", "Payloads > Python Deserialization > Overview", "Generic page introduction without any CVE.", ["Generic page introduction without any CVE."]),
            ("PyYAML", "Payloads > Python Deserialization > PyYAML", "CVE-2019-20477 allows arbitrary code execution via yaml.load.", ["CVE-2019-20477 allows arbitrary code execution via yaml.load."]),
        ],
    )
    store.conn.commit()

    res = store.lookup_cve("CVE-2019-20477")
    assert res["match_count"] == 1
    m = res["matches"][0]
    assert "CVE-2019-20477" in m["excerpt"]
    sec_row = store.conn.execute("SELECT heading FROM sections WHERE id = ?", (m["section_id"],)).fetchone()
    assert sec_row["heading"] == "PyYAML"
    store.close()


def test_parse_cve_v5_json_adp_metrics_and_cwe_fallback():
    from secrag.chunker import parse_cve_v5_json

    data = {
        "cveMetadata": {"cveId": "CVE-2025-99999", "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "title": "ADP-scored RCE",
                "descriptions": [{"lang": "en", "value": "Remote code execution vulnerability in ExampleServer allows unauthenticated attackers to execute arbitrary commands."}],
                "affected": [{"vendor": "Example", "product": "Server"}],
            },
            "adp": [
                {
                    "providerMetadata": {"shortName": "CISA-ADP"},
                    "problemTypes": [{"descriptions": [{"cweId": "CWE-78", "description": "OS Command Injection"}]}],
                    "metrics": [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}],
                }
            ],
        },
    }
    parsed = parse_cve_v5_json(data, "2025/9xxx/CVE-2025-99999.json")
    assert parsed is not None
    assert parsed["cvss_float"] == 9.8
    assert parsed["is_high_signal"] is True
    assert "Severity: critical (CVSS 9.8)" in parsed["full_text"]
    assert "CWE-78" in parsed["full_text"]


def test_exact_fts5_stem_df_ignores_typo_prefixes_and_absent_cves(tmp_path):
    """SECRAG-R3-001: _token_doc_freq must use SQLite's exact FTS5 stem rather than
    longest-prefix matching (which gets fooled by typo terms like 'authorizati' or
    shorter CVE prefixes)."""
    store = KnowledgeStore(data_dir=tmp_path)
    # 5 docs containing real English words
    for i in range(5):
        text = f"Authorization and authentication vulnerability deserialization guide {i}"
        store.upsert_document(
            source="hacktricks",
            category="web",
            rel_path=f"doc-{i}.md",
            title=f"Doc {i}",
            url="",
            tags=["web"],
            cves=[],
            full_text=text,
            sections_with_chunks=[(f"Doc {i}", f"HT > {i}", text, [text])],
        )
    # 1 doc containing truncated typo strings + a 4-digit CVE prefix
    typo_text = "Broken authorizati authenticatio vulnerabilit deserializa CVE-2025-1234"
    store.upsert_document(
        source="hacktricks",
        category="web",
        rel_path="typos.md",
        title="Typos",
        url="",
        tags=["web"],
        cves=["CVE-2025-1234"],
        full_text=typo_text,
        sections_with_chunks=[("Typos", "HT > Typos", typo_text, [typo_text])],
    )
    store.conn.commit()

    assert store._token_doc_freq("authorization") == 5
    assert store._token_doc_freq("authentication") == 5
    assert store._token_doc_freq("vulnerability") == 5
    assert store._token_doc_freq("deserialization") == 5
    # Exact absent 5-digit CVE must return 0, not match 4-digit CVE-2025-1234
    assert store._token_doc_freq("CVE-2025-12345") == 0
    assert store._token_doc_freq("CVE-2025-1234") == 1
    store.close()


def test_atomic_fts5_migration_and_transient_vocab_error_recovery(tmp_path, monkeypatch):
    """SECRAG-R3-002: legacy FTS5 migration commits atomically and transient OperationalError
    in _token_doc_freq must not permanently disable vocab lookups."""
    import sqlite3

    store = KnowledgeStore(data_dir=tmp_path)
    store.upsert_document(
        source="hacktricks",
        category="web",
        rel_path="auth.md",
        title="Auth Guide",
        url="",
        tags=["web"],
        cves=[],
        full_text="Authorization bypass via /etc/passwd and .git/config",
        sections_with_chunks=[
            ("Auth", "HT > Auth", "Authorization bypass via /etc/passwd and .git/config", ["Authorization bypass via /etc/passwd and .git/config"])
        ],
    )
    store.conn.commit()

    # Downgrade chunks_fts to the legacy tokenizer ('-_.:/') to test migration.
    store.conn.executescript(
        """
        DROP TABLE chunks_fts_vocab;
        DROP TABLE chunks_fts;
        CREATE VIRTUAL TABLE chunks_fts USING fts5(
            title, breadcrumb, tags, cves, content,
            content='chunks', content_rowid='id',
            tokenize='porter unicode61 tokenchars ''-_.:/'''
        );
        CREATE VIRTUAL TABLE chunks_fts_vocab USING fts5vocab(chunks_fts, row);
        INSERT INTO chunks_fts(chunks_fts) VALUES('rebuild');
        """
    )
    store.close()

    # Re-open triggers atomic migration and preserves indexed rows.
    migrated = KnowledgeStore(data_dir=tmp_path)
    fts_sql = migrated.conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'chunks_fts'"
    ).fetchone()["sql"]
    assert "-_.:/" not in fts_sql
    assert len(migrated.fts_search(".git/config")) == 1
    assert migrated._token_doc_freq("authorization") == 1

    # Simulate transient SQLITE_BUSY: must return 1000 once, NOT latch vocab disabled.
    real_single = migrated._single_term_doc_freq
    calls = {"n": 0}

    def flaky_single(low: str) -> int:
        calls["n"] += 1
        if calls["n"] == 1:
            raise sqlite3.OperationalError("database is locked")
        return real_single(low)

    monkeypatch.setattr(migrated, "_single_term_doc_freq", flaky_single)
    assert migrated._token_doc_freq("authorization") == 1000
    assert migrated._vocab_missing_sig is None
    assert migrated._token_doc_freq("authorization") == 1
    migrated.close()


def test_corrupt_vector_index_degrades_cleanly_and_transient_error_not_cached(tmp_path):
    """SECRAG-R3-003 & SECRAG-R3-004: corrupt kb.usearch falls back to FTS5 in search()
    and stats(); transient embedder errors are not cached; stats() counts from SQLite."""
    store = KnowledgeStore(data_dir=tmp_path)
    embedder = _DummyEmbedder()
    _, cids1, _ = store.upsert_document(
        source="hacktricks",
        category="web",
        rel_path="ssrf.md",
        title="SSRF Guide",
        url="",
        tags=["ssrf"],
        cves=[],
        full_text="SSRF metadata 169.254.169.254 bypass",
        sections_with_chunks=[("SSRF", "HT > SSRF", "SSRF metadata 169.254.169.254 bypass", ["SSRF metadata 169.254.169.254 bypass"])],
        embed_chunks=True,
    )
    _, _, _ = store.upsert_document(
        source="cvelist-v5",
        category="cve",
        rel_path="low.json",
        title="Low CVE",
        url="",
        tags=["cve"],
        cves=[],
        full_text="Minor banner disclosure",
        sections_with_chunks=[("Low", "CVE > Low", "Minor banner disclosure", ["Minor banner disclosure"])],
        embed_chunks=False,
    )
    store.conn.commit()
    store.mark_chunks_embedded(cids1)
    store.update_ingestion_state("hacktricks", 1, "done")
    store.update_ingestion_state("cvelist-v5", 2, "done")

    # Write corrupt bytes to kb.usearch -> stats() & search() must degrade cleanly instead of crashing.
    store.vec_path.write_bytes(b"corrupt-usearch-data")
    st = store.stats()
    assert st["chunks"] == 2
    assert st["embedded_chunks"] == 1
    assert st["lexical_only_chunks"] == 1
    assert st["pending_embed_chunks"] == 0
    assert st["vector_index_entries"] == 0

    retriever = HybridRetriever(store=store, embedder=embedder, reranker=None)
    retriever.reranker.enabled = False
    res_corrupt = retriever.search("SSRF metadata bypass", top_k=3)
    assert res_corrupt["mode"] == "fts5"
    assert len(res_corrupt["results"]) == 1

    # Now build a real vector index and simulate a one-time embed_query failure.
    store.vec_path.unlink()
    vec_idx = store.open_writable_vector_index()
    vec = embedder.embed_documents(["SSRF metadata 169.254.169.254 bypass"])
    vec_idx.add(np.asarray(cids1, dtype=np.uint64), vec.astype(np.float16))
    store.save_vector_index_atomic(vec_idx)

    class _FlakyEmbedder(_DummyEmbedder):
        def __init__(self):
            self.failed_once = False

        def embed_query(self, query: str) -> np.ndarray:
            if not self.failed_once:
                self.failed_once = True
                raise RuntimeError("transient ONNX error")
            return super().embed_query(query)

    retriever2 = HybridRetriever(store=store, embedder=_FlakyEmbedder(), reranker=None)
    retriever2.reranker.enabled = False
    first = retriever2.search("SSRF metadata bypass", top_k=3)
    assert first["mode"] == "fts5"
    assert not first.get("cached")
    # Second call must NOT receive a cached degraded fts5 response — it must succeed in hybrid mode.
    second = retriever2.search("SSRF metadata bypass", top_k=3)
    assert second["mode"] == "hybrid"
    assert not second.get("cached")
    store.close()


def test_cvelist_v5_incremental_refresh_preserves_lexical_only_tier(tmp_path, monkeypatch):
    """SECRAG-R4-001: known_cve_ids(exclude_source='cvelist-v5') prevents updated low-signal
    CVEListV5 entries from being silently promoted from lexical-only (embedded=2) to dense embedding."""
    import json
    from secrag import ingest as ing

    src_dir = tmp_path / "sources"
    cve_dir = src_dir / "cvelistV5" / "cves" / "2025" / "1xxx"
    cve_dir.mkdir(parents=True)

    def _make_cve_json(cve_id: str, desc: str, score: float, severity: str) -> str:
        return json.dumps(
            {
                "cveMetadata": {"cveId": cve_id, "state": "PUBLISHED"},
                "containers": {
                    "cna": {
                        "title": f"{cve_id} test",
                        "descriptions": [{"lang": "en", "value": desc}],
                        "affected": [{"vendor": "Example", "product": "App"}],
                        "metrics": [{"cvssV3_1": {"baseScore": score, "baseSeverity": severity}}],
                    }
                },
            }
        )

    low_path = cve_dir / "CVE-2025-1001.json"
    kev_low_path = cve_dir / "CVE-2025-1002.json"
    low_path.write_text(
        _make_cve_json(
            "CVE-2025-1001",
            "Minor information disclosure in Example App banner header allows low-impact fingerprinting.",
            4.3,
            "MEDIUM",
        ),
        encoding="utf-8",
    )
    kev_low_path.write_text(
        _make_cve_json(
            "CVE-2025-1002",
            "Medium flaw in Example App that is actively exploited in the wild and tracked in CISA KEV.",
            5.3,
            "MEDIUM",
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(ing, "_git_sync", lambda url, dest, sparse_paths=None: "rev-1")
    store = KnowledgeStore(data_dir=tmp_path / "db")
    # Seed CVE-2025-1002 from an external high-signal source (cisa-kev).
    store.upsert_document(
        source="cisa-kev",
        category="cve",
        rel_path="kev/CVE-2025-1002",
        title="CVE-2025-1002 KEV",
        url="",
        tags=["kev"],
        cves=["CVE-2025-1002"],
        full_text="CVE-2025-1002 exploited in the wild.",
        sections_with_chunks=[("KEV", "KEV > CVE-2025-1002", "CVE-2025-1002 exploited in the wild.", ["CVE-2025-1002 exploited in the wild."])],
        cve_entries=[("CVE-2025-1002", "medium", True, "Exploited in the wild")],
    )
    store.conn.commit()

    ing.ingest_cvelist_v5(store, src_dir)
    assert store.known_cve_ids() == {"CVE-2025-1001", "CVE-2025-1002"}
    assert store.known_cve_ids(exclude_source="cvelist-v5") == {"CVE-2025-1002"}

    def _embed_flag(cve_id: str) -> int:
        row = store.conn.execute(
            "SELECT embedded FROM chunks WHERE source = 'cvelist-v5' AND cves LIKE ?",
            (f"%{cve_id}%",),
        ).fetchone()
        assert row is not None
        return int(row["embedded"])

    assert _embed_flag("CVE-2025-1001") == 2
    assert _embed_flag("CVE-2025-1002") == 0

    # Simulate upstream CVEListV5 JSON edit to the low-signal CVE and re-ingest.
    low_path.write_text(
        _make_cve_json(
            "CVE-2025-1001",
            "Updated description: minor information disclosure in Example App banner header (refreshed).",
            4.3,
            "MEDIUM",
        ),
        encoding="utf-8",
    )
    ing.ingest_cvelist_v5(store, src_dir)

    # Low-signal CVE must stay lexical-only (embedded=2), not be promoted to embedded=0.
    assert _embed_flag("CVE-2025-1001") == 2
    assert _embed_flag("CVE-2025-1002") == 0
    store.close()


def test_ingest_privesc_bins_multi_hop_and_cyclic_aliases(tmp_path, monkeypatch):
    """SECRAG-R4-002: GTFOBins multi-hop alias chains (e.g. rview -> view -> vim) must resolve
    completely, invalidate hashes when any hop changes, and safely ignore cyclic/dangling aliases."""
    from secrag import ingest as ing

    src_dir = tmp_path / "sources"
    gtfo_dir = src_dir / "gtfobins" / "_gtfobins"
    gtfo_dir.mkdir(parents=True)

    (gtfo_dir / "vim").write_text(
        "---\ncomment: Classic vi editor.\nfunctions:\n  shell:\n  - code: vim -c ':!/bin/sh'\n    contexts:\n      sudo:\n      suid:\n...\n",
        encoding="utf-8",
    )
    (gtfo_dir / "view").write_text("---\nalias: vim\n...\n", encoding="utf-8")
    (gtfo_dir / "rview").write_text("---\nalias: view\n...\n", encoding="utf-8")
    (gtfo_dir / "cycle-a").write_text("---\nalias: cycle-b\n...\n", encoding="utf-8")
    (gtfo_dir / "cycle-b").write_text("---\nalias: cycle-a\n...\n", encoding="utf-8")
    (gtfo_dir / "self-cycle").write_text("---\nalias: self-cycle\n...\n", encoding="utf-8")
    (gtfo_dir / "dangling").write_text("---\nalias: missing-bin\n...\n", encoding="utf-8")

    monkeypatch.setattr(ing, "_git_sync", lambda url, dest: "test-rev")
    store = KnowledgeStore(data_dir=tmp_path / "db")
    ing.ingest_privesc_bins(store, src_dir)

    docs = {
        r["rel_path"]: {
            "id": int(r["id"]),
            "title": r["title"],
            "url": r["url"],
            "tags": r["tags"],
            "content_hash": r["content_hash"],
            "full_text": store._load_document_text(int(r["id"])),
        }
        for r in store.conn.execute(
            "SELECT id, rel_path, title, url, tags, content_hash FROM documents"
        ).fetchall()
    }
    assert "gtfobins/rview" in docs
    assert "gtfobins/view" in docs
    assert "gtfobins/vim" in docs
    assert "gtfobins/cycle-a" not in docs
    assert "gtfobins/cycle-b" not in docs
    assert "gtfobins/self-cycle" not in docs
    assert "gtfobins/dangling" not in docs

    rview = docs["gtfobins/rview"]
    assert rview["url"].endswith("/gtfobins/vim/")
    assert "Alias for `vim`." in rview["full_text"]
    assert "vim -c ':!/bin/sh'" in rview["full_text"]
    assert "rview" in rview["tags"] and "vim" in rview["tags"]
    old_hash = rview["content_hash"]

    # Modifying intermediate hop ('view') or terminal hop ('vim') must change rview's content_hash.
    (gtfo_dir / "view").write_text("---\n# updated intermediate comment\nalias: vim\n...\n", encoding="utf-8")
    ing.ingest_privesc_bins(store, src_dir)
    new_hash = store.conn.execute(
        "SELECT content_hash FROM documents WHERE rel_path = 'gtfobins/rview'"
    ).fetchone()["content_hash"]
    assert new_hash != old_hash
    store.close()


def test_upsert_document_no_cross_section_cve_pollution_and_embed_cap(tmp_path):
    """SECRAG-R7-001: Multi-section docs must not stamp unrelated chunks with doc-level CVEs;
    single-section docs still inherit doc CVEs; iter_unembedded_chunks caps CVE header length."""
    store = KnowledgeStore(data_dir=tmp_path / "db")

    # 1. Multi-section document: only the section mentioning CVE-2026-34606 should carry it.
    store.upsert_document(
        source="hacktricks",
        category="web",
        rel_path="web/example.md",
        title="Example Web Tricks",
        url="https://example.invalid/web",
        tags=["web"],
        cves=["CVE-2026-34606"],
        full_text="## Vuln\nExploit CVE-2026-34606 via header smuggling.\n\n## Other\nGeneral tips.\n\n## References\nhttps://example.invalid",
        sections_with_chunks=[
            ("Vuln", "Example > Vuln", "Exploit CVE-2026-34606 via header smuggling.", ["Exploit CVE-2026-34606 via header smuggling."]),
            ("Other", "Example > Other", "General tips without any vulnerability identifier.", ["General tips without any vulnerability identifier."]),
            ("References", "Example > References", "https://example.invalid/ref", ["https://example.invalid/ref"]),
        ],
    )

    # 2. Single-section document (e.g. Nuclei / CVEListV5 / Exploit-DB) whose chunk doesn't repeat the CVE.
    store.upsert_document(
        source="nuclei",
        category="cve",
        rel_path="http/cves/2026/CVE-2026-99999.yaml",
        title="CVE-2026-99999 Template",
        url="",
        tags=["nuclei"],
        cves=["CVE-2026-99999"],
        full_text="GET /admin HTTP/1.1",
        sections_with_chunks=[
            ("Template", "Nuclei > Template", "GET /admin HTTP/1.1", ["GET /admin HTTP/1.1"]),
        ],
    )

    # 3. Chunk with many CVEs (>8): iter_unembedded_chunks must cap CVE header so body isn't crowded out.
    many_cves = [f"CVE-2026-{10000 + i}" for i in range(25)]
    many_body = "Unique exploit body marker XYZ123. " + " ".join(many_cves)
    store.upsert_document(
        source="bugbounty-writeups",
        category="writeups",
        rel_path="top.md",
        title="Top Writeups",
        url="",
        tags=["writeups"],
        cves=many_cves,
        full_text=many_body,
        sections_with_chunks=[
            ("Top", "Top Writeups", many_body, [many_body]),
        ],
    )
    store.conn.commit()

    rows = {
        r["breadcrumb"]: r["cves"]
        for r in store.conn.execute("SELECT breadcrumb, cves FROM chunks").fetchall()
    }
    assert rows["Example > Vuln"] == "CVE-2026-34606"
    assert rows["Example > Other"] == ""
    assert rows["Example > References"] == ""
    assert rows["Nuclei > Template"] == "CVE-2026-99999"

    # Verify iter_unembedded_chunks caps the CVE bracket header at 8 CVEs.
    embedded_texts = {}
    for batch in store.iter_unembedded_chunks(batch_size=64):
        for cid, txt in batch:
            bc = store.conn.execute("SELECT breadcrumb FROM chunks WHERE id = ?", (cid,)).fetchone()["breadcrumb"]
            embedded_texts[bc] = txt

    top_header = embedded_texts["Top Writeups"].splitlines()[0]
    assert "CVE-2026-10000" in top_header
    assert "CVE-2026-10007" in top_header
    assert "CVE-2026-10008" not in top_header
    assert "Unique exploit body marker XYZ123." in embedded_texts["Top Writeups"][:2400]
    store.close()


def test_chunk_markdown_fences_in_lists_blockquotes_and_nested_backticks():
    """SECRAG-R7-002: List/blockquote fences, info-string lines inside open fences,
    shorter nested fences inside 4-backtick fences, and inline triple-backtick spans
    must never invert fence state in chunk_markdown or _split_section_to_chunks."""
    from secrag.chunker import _split_section_to_chunks, chunk_markdown

    md = "\n".join([
        "# Root Guide",
        "Introductory text long enough to exceed the minimum section threshold.",
        "",
        "## List Fence Section",
        "   - ```json",
        '     {"key": "# not a heading"}',
        "     ```",
        "",
        "## Blockquote Fence Section",
        "> ```bash",
        "> # bash comment should stay inside code block",
        "> echo ok",
        "> ```",
        "",
        "## Nested Four-Backtick Section",
        "````markdown",
        "```sql",
        "## sql comment not a heading",
        "SELECT 1;",
        "```",
        "````",
        "",
        "## Info String Inside Open Fence",
        "```yaml",
        "```yaml",
        "# yaml comment inside open block",
        "key: val",
        "```",
        "",
        "## Inline Backticks Section",
        "- ```inline``` should not open a fence at all",
        "",
        "## Final Real Heading",
        "This final heading must be parsed as its own section after all code blocks.",
    ])

    sections = chunk_markdown(md, doc_title="Root Guide", root_breadcrumb="Guide")
    headings = [h for h, _, _, _ in sections]
    assert headings == [
        "Root Guide",
        "List Fence Section",
        "Blockquote Fence Section",
        "Nested Four-Backtick Section",
        "Info String Inside Open Fence",
        "Inline Backticks Section",
        "Final Real Heading",
    ]
    assert all("sql comment" not in h.lower() and "bash comment" not in h.lower() for h in headings)

    # Also exercise _split_section_to_chunks on an oversized section with nested 4-backtick and list fences.
    big_section = "\n".join([
        "## Big Section",
        "Lead paragraph " + ("a " * 200),
        "",
        "   - ```json",
        '     {"a": 1}',
        "     ```",
        "",
        "````markdown",
        "```sql",
        "SELECT 1;",
        "```",
        "````",
        "",
        "Trailing paragraph " + ("b " * 200),
    ])
    chunks = _split_section_to_chunks(big_section, target=300, hard_max=500)
    assert len(chunks) >= 2
    joined = "\n\n".join(chunks)
    assert "SELECT 1;" in joined
    assert "Trailing paragraph" in joined
    # The nested 4-backtick block must stay atomic in a single chunk.
    assert any("````markdown" in c and "````" in c.splitlines()[-1] for c in chunks)


def test_ingest_nuclei_includes_exposures_files_dir(tmp_path, monkeypatch):
    """SECRAG-R7-003: Nuclei templates under http/exposures/files/ must not be skipped."""
    from secrag import ingest as ing

    src_dir = tmp_path / "sources"
    files_dir = src_dir / "nuclei-templates" / "http" / "exposures" / "files"
    files_dir.mkdir(parents=True)
    (files_dir / "appsettings-file-disclosure.yaml").write_text(
        "\n".join([
            "id: appsettings-file-disclosure",
            "info:",
            "  name: ASP.NET appsettings.json Disclosure",
            "  author: test",
            "  severity: medium",
            "  description: Detects exposed appsettings.json configuration files containing secrets.",
            "  tags: exposure,files,config",
            "http:",
            "  - method: GET",
            "    path:",
            '      - "{{BaseURL}}/appsettings.json"',
        ]),
        encoding="utf-8",
    )

    monkeypatch.setattr(ing, "_git_sync", lambda url, dest: "nuclei-rev")
    store = KnowledgeStore(data_dir=tmp_path / "db")
    ing.ingest_nuclei(store, src_dir)

    rows = store.conn.execute(
        "SELECT rel_path, title FROM documents WHERE source = 'nuclei'"
    ).fetchall()
    rel_paths = [r["rel_path"] for r in rows]
    assert "http/exposures/files/appsettings-file-disclosure.yaml" in rel_paths
    store.close()


def test_infer_category_from_path_spaces_and_word_boundaries():
    from secrag.chunker import infer_category_from_path

    # PayloadsAllTheThings spaced/full-name directories must map to accurate categories.
    assert infer_category_from_path("payloads", "SQL Injection/README.md") == "web"
    assert infer_category_from_path("payloads", "Server Side Template Injection/README.md") == "web"
    assert infer_category_from_path("payloads", "Server Side Request Forgery/README.md") == "web"
    assert infer_category_from_path("payloads", "Cross-Site Request Forgery/README.md") == "web"
    assert infer_category_from_path("payloads", "Insecure Direct Object References/README.md") == "web"
    assert infer_category_from_path("payloads", "File Inclusion/README.md") == "web"
    assert infer_category_from_path("payloads", "Command Injection/README.md") == "web"
    assert infer_category_from_path("payloads", "Request Smuggling/README.md") == "web"
    assert infer_category_from_path("payloads", "Upload Insecure Files/README.md") == "web"
    assert infer_category_from_path("payloads", "Prototype Pollution/README.md") == "web"
    assert infer_category_from_path("payloads", "Open Redirect/README.md") == "web"
    assert infer_category_from_path("payloads", "CORS Misconfiguration/README.md") == "web"
    assert infer_category_from_path("payloads", "CRLF Injection/README.md") == "web"
    assert infer_category_from_path("payloads", "Directory Traversal/README.md") == "web"
    assert infer_category_from_path("payloads", "Active Directory Attack/README.md") == "ad"
    assert infer_category_from_path("payloads", "Methodology and Resources/Linux - Privilege Escalation.md") == "privesc"
    assert infer_category_from_path("payloads", "GraphQL Injection/README.md") == "api"
    assert infer_category_from_path("payloads", "API Key Leaks/README.md") == "api"

    # Substring false positives must NOT be misclassified into 'api'.
    assert infer_category_from_path("payloads", "Methodology and Resources/Windows - DPAPI.md") != "api"
    assert infer_category_from_path("hacktricks", "escaping-from-gui-applications.md") != "api"
    assert infer_category_from_path("hacktricks", "interesting-windows-registry-keys.md") != "api"
    assert infer_category_from_path("hacktricks", "prestashop.md") != "api"


def test_lookup_cve_canonicalization_and_no_fts_false_matches(tmp_path):
    store = KnowledgeStore(data_dir=tmp_path)
    md1 = "# CVE-2021-44228 Log4Shell\n\nApache Log4j2 JNDI RCE vulnerability."
    store.upsert_document(
        source="cisa-kev",
        category="cve",
        rel_path="kev/CVE-2021-44228.md",
        title="CVE-2021-44228: Apache Log4j2",
        url="",
        tags=["cve", "kev"],
        cves=["CVE-2021-44228"],
        full_text=md1,
        sections_with_chunks=chunk_markdown(md1, doc_title="CVE-2021-44228"),
        cve_entries=[("CVE-2021-44228", "critical", True, "Log4Shell")],
    )
    md2 = "# CVE-2021-30807 Apple IOMobileFrameBuffer\n\nMemory corruption in 2021 kernel driver."
    store.upsert_document(
        source="cvelist-v5",
        category="cve",
        rel_path="2021/CVE-2021-30807.md",
        title="CVE-2021-30807",
        url="",
        tags=["cve"],
        cves=["CVE-2021-30807"],
        full_text=md2,
        sections_with_chunks=chunk_markdown(md2, doc_title="CVE-2021-30807"),
        cve_entries=[("CVE-2021-30807", "high", False, "Apple bug")],
    )
    store.conn.commit()

    for variant in [
        "CVE 2021 44228",
        "cve_2021_44228",
        "CVE-2021-44228 (Log4Shell)",
        "2021-44228",
    ]:
        res = store.lookup_cve(variant)
        assert res["cve_id"] == "CVE-2021-44228"
        assert res["is_kev"] is True
        assert res["match_count"] == 1
        assert res["matches"][0]["title"].startswith("CVE-2021-44228")

    # Non-CVE inputs with digits must NOT invoke relaxed FTS5 and match unrelated 2021 docs.
    bad = store.lookup_cve("CVE 2021 invalid")
    assert bad["match_count"] == 0
    assert bad["matches"] == []
    store.close()


def test_retriever_diversifies_beyond_40_chunks_in_rrf_pool(tmp_path):
    store = KnowledgeStore(data_dir=tmp_path)
    embedder = _DummyEmbedder()

    # Insert 2 huge docs with 25 chunks each (50 chunks total matching the query) plus a 3rd doc.
    for doc_idx in (1, 2):
        sections = [
            (
                f"Section {s}",
                f"LongDoc{doc_idx} > Section {s}",
                f"graphql introspection auth bypass payload {doc_idx}-{s}",
                [f"graphql introspection auth bypass payload {doc_idx}-{s}"],
            )
            for s in range(25)
        ]
        store.upsert_document(
            source="hacktricks",
            category="api",
            rel_path=f"api/long{doc_idx}.md",
            title=f"Long GraphQL Doc {doc_idx}",
            url="",
            tags=["graphql", "api"],
            cves=[],
            full_text="graphql introspection auth bypass",
            sections_with_chunks=sections,
        )
    # 3rd doc matches only weakly (rank > 40 in FTS/vector) unless all 80 RRF candidates are inspected.
    store.upsert_document(
        source="payloads",
        category="api",
        rel_path="api/graphql_third.md",
        title="Third GraphQL Doc",
        url="",
        tags=["graphql"],
        cves=[],
        full_text="graphql bypass",
        sections_with_chunks=[("Third", "Third", "graphql bypass note", ["graphql bypass note"])],
    )
    store.conn.commit()

    vec_idx = store.open_writable_vector_index()
    for batch in store.iter_unembedded_chunks(batch_size=64):
        ids = [cid for cid, _ in batch]
        texts = [t for _, t in batch]
        vecs = embedder.embed_documents(texts)
        vec_idx.add(np.asarray(ids, dtype=np.uint64), vecs.astype(np.float16))
        store.mark_chunks_embedded(ids)
    store.save_vector_index_atomic(vec_idx)

    # Mock fts_search & vector_search to return 40 chunks from docs 1+2 and doc 3 at rank 45.
    all_chunks = store.conn.execute("SELECT id, doc_id FROM chunks ORDER BY id").fetchall()
    long_ids = [int(r["id"]) for r in all_chunks if int(r["doc_id"]) in (1, 2)]
    third_id = [int(r["id"]) for r in all_chunks if int(r["doc_id"]) == 3][0]
    store.fts_search = lambda *a, **kw: [(cid, -float(50 - i)) for i, cid in enumerate(long_ids[:40])]
    store.vector_search = lambda *a, **kw: [(cid, 0.9) for cid in long_ids[20:50]] + [(third_id, 0.5)]

    retriever = HybridRetriever(store=store, embedder=embedder, reranker=None)
    retriever.reranker.enabled = False
    res = retriever.search("graphql introspection auth bypass", category="api", top_k=5, max_per_doc=2)
    doc_ids = {r["doc_id"] for r in res["results"]}
    assert len(res["results"]) == 5
    assert 3 in doc_ids
    store.close()


def test_embeddings_empty_onnx_threads_and_mps_cache_dir_and_dcl(monkeypatch):
    import sys
    import threading
    import types
    from secrag.embeddings import DEFAULT_ONNX_THREADS, LocalEmbedder, LocalReranker

    # 1. Empty / invalid SECRAG_ONNX_THREADS must not crash with ValueError.
    for bad_val in ("", "   ", "not-an-int", "-2", "0"):
        monkeypatch.setenv("SECRAG_ONNX_THREADS", bad_val)
        emb = LocalEmbedder()
        rer = LocalReranker()
        assert emb.threads == DEFAULT_ONNX_THREADS
        assert rer.threads == DEFAULT_ONNX_THREADS

    monkeypatch.setenv("SECRAG_ONNX_THREADS", "6")
    assert LocalEmbedder().threads == 6
    assert LocalReranker().threads == 6

    # 2. _ensure_mps must pass cache_dir and hold _mps_checked=False until load finishes.
    entered = threading.Event()
    release = threading.Event()
    captured_kwargs: list[dict] = []

    class _FakeModel:
        def to(self, dev):
            return self
        def eval(self):
            return self

    class _FakeAutoTokenizer:
        @staticmethod
        def from_pretrained(name, **kwargs):
            captured_kwargs.append(dict(kwargs))
            entered.set()
            release.wait(timeout=3)
            return object()

    class _FakeAutoModel:
        @staticmethod
        def from_pretrained(name, **kwargs):
            captured_kwargs.append(dict(kwargs))
            return _FakeModel()

    fake_torch = types.SimpleNamespace(
        float16="fp16",
        backends=types.SimpleNamespace(mps=types.SimpleNamespace(is_available=lambda: True)),
    )
    fake_transformers = types.SimpleNamespace(AutoModel=_FakeAutoModel, AutoTokenizer=_FakeAutoTokenizer)
    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    monkeypatch.setitem(sys.modules, "transformers", fake_transformers)

    emb = LocalEmbedder(cache_dir="/tmp/custom-hf-cache", prefer_mps=True)
    results: list[bool] = []
    t1 = threading.Thread(target=lambda: results.append(emb._ensure_mps()))
    t1.start()
    assert entered.wait(timeout=2)
    # Concurrent caller must block on _lock rather than seeing _mps_checked=True with _mps_model=None!
    t2_res: list[bool] = []
    t2 = threading.Thread(target=lambda: t2_res.append(emb._ensure_mps()))
    t2.start()
    release.set()
    t1.join(timeout=3)
    t2.join(timeout=3)
    assert results == [True]
    assert t2_res == [True]
    assert all(kw.get("cache_dir") == "/tmp/custom-hf-cache" for kw in captured_kwargs)


def test_ingest_unknown_source_exits_nonzero(monkeypatch, capsys):
    import sys
    from secrag import ingest as ing

    monkeypatch.setattr(sys, "argv", ["secrag-ingest", "--source", "gtfobins"])
    with pytest.raises(SystemExit) as excinfo:
        ing.main()
    assert excinfo.value.code != 0
    err = capsys.readouterr().err
    assert "gtfobins" in err
    assert "privesc-bins" in err


def test_ingest_stats_opens_readonly_and_skips_sources_dir(tmp_path, monkeypatch, capsys):
    import json
    import sqlite3
    import sys
    from secrag import ingest as ing

    # Seed an existing DB and hold a concurrent write lock via BEGIN IMMEDIATE.
    seed = KnowledgeStore(data_dir=tmp_path)
    seed.upsert_document(
        source="hacktricks",
        category="web",
        rel_path="web/stats.md",
        title="Stats Test",
        url="",
        tags=["web"],
        cves=[],
        full_text="# Stats\n\nBody text.",
        sections_with_chunks=chunk_markdown("# Stats\n\nBody text.", doc_title="Stats Test"),
    )
    seed.conn.commit()
    seed.close()

    # Hold an active write lock from another connection (simulating an active ingest run).
    writer = sqlite3.connect(str(tmp_path / "kb.sqlite"), timeout=1.0)
    writer.execute("BEGIN IMMEDIATE")
    try:
        orig_ks = ing.KnowledgeStore
        seen_ro: list[bool] = []

        def _spy_ks(*a, **kw):
            seen_ro.append(bool(kw.get("read_only", False)))
            return orig_ks(*a, **kw)

        monkeypatch.setattr(ing, "KnowledgeStore", _spy_ks)
        monkeypatch.setattr(sys, "argv", ["secrag-ingest", "--data-dir", str(tmp_path), "--stats"])
        ing.main()

        assert seen_ro == [True]
        out = json.loads(capsys.readouterr().out)
        assert out["documents"] == 1
        assert not (tmp_path / "_sources").exists()
    finally:
        writer.rollback()
        writer.close()


def test_ingest_error_rolls_back_partial_transaction_and_savepoint(tmp_path, monkeypatch):
    import sys
    from secrag import ingest as ing

    # 1. KnowledgeStore.upsert_document must remain atomic via SAVEPOINT on mid-upsert error.
    store = KnowledgeStore(data_dir=tmp_path)
    store.upsert_document(
        source="hacktricks",
        category="web",
        rel_path="web/atomic.md",
        title="Original Atomic Doc",
        url="",
        tags=["web"],
        cves=[],
        full_text="# Original\n\nIntact body.",
        sections_with_chunks=[("Original", "Original Atomic Doc > Original", "Intact body.", ["Intact body."])],
    )
    store.conn.commit()

    # Passing a malformed cve_entries tuple raises AttributeError AFTER DELETE FROM documents.
    with pytest.raises(AttributeError):
        store.upsert_document(
            source="hacktricks",
            category="web",
            rel_path="web/atomic.md",
            title="Replacement That Fails",
            url="",
            tags=["web"],
            cves=[],
            full_text="# Replacement\n\nDifferent content.",
            sections_with_chunks=[("Replacement", "Replacement", "Different content.", ["Different content."])],
            cve_entries=[(None, "high", False, "boom")],  # type: ignore[list-item]
        )
    # Even if a caller commits afterwards, the original document and its chunks must be intact.
    store.conn.commit()
    row = store.conn.execute(
        "SELECT title FROM documents WHERE source = 'hacktricks' AND rel_path = 'web/atomic.md'"
    ).fetchone()
    assert row is not None and row["title"] == "Original Atomic Doc"
    chunk_cnt = store.conn.execute("SELECT COUNT(*) FROM chunks WHERE source = 'hacktricks'").fetchone()[0]
    assert chunk_cnt == 1

    # 2. ingest_bugbounty_writeups must roll back uncommitted partial writes when a repo fails.
    def _fake_git_sync(url, dest, **kw):
        dest.mkdir(parents=True, exist_ok=True)
        return "deadbeef"

    call_idx = {"n": 0}

    def _fake_ingest_tree(st, **kw):
        call_idx["n"] += 1
        if call_idx["n"] == 1:
            st.upsert_document(
                source="bugbounty-writeups",
                category="writeups",
                rel_path="repo1/partial.md",
                title="Partial Uncommitted",
                url="",
                tags=["writeups"],
                cves=[],
                full_text="partial body",
                sections_with_chunks=[("H", "H", "partial body", ["partial body"])],
            )
            raise RuntimeError("simulated repo1 failure before commit")
        return 0

    monkeypatch.setattr(ing, "_git_sync", _fake_git_sync)
    monkeypatch.setattr(ing, "_ingest_markdown_tree", _fake_ingest_tree)
    ing.ingest_bugbounty_writeups(store, tmp_path / "_sources")
    store.conn.commit()
    assert (
        store.conn.execute(
            "SELECT COUNT(*) FROM documents WHERE source = 'bugbounty-writeups'"
        ).fetchone()[0]
        == 0
    )
    store.close()

    # 3. ingest.main() must roll back uncommitted writes before update_ingestion_state(..., "error") commits.
    def _failing_source(st: KnowledgeStore, src_dir):
        st.upsert_document(
            source="hacktricks",
            category="web",
            rel_path="web/uncommitted.md",
            title="Should Roll Back",
            url="",
            tags=["web"],
            cves=[],
            full_text="should not survive",
            sections_with_chunks=[("H", "H", "should not survive", ["should not survive"])],
        )
        raise RuntimeError("mid-batch crash")

    monkeypatch.setattr(ing, "SOURCES", [("hacktricks", 1, _failing_source)])
    monkeypatch.setattr(
        sys,
        "argv",
        ["secrag-ingest", "--data-dir", str(tmp_path), "--source", "hacktricks", "--skip-embed"],
    )
    ing.main()

    check = KnowledgeStore(data_dir=tmp_path, read_only=True)
    try:
        assert (
            check.conn.execute(
                "SELECT COUNT(*) FROM documents WHERE rel_path = 'web/uncommitted.md'"
            ).fetchone()[0]
            == 0
        )
        st_row = check.conn.execute(
            "SELECT status, error FROM ingestion_state WHERE source = 'hacktricks'"
        ).fetchone()
        assert st_row["status"] == "error"
        assert "mid-batch crash" in st_row["error"]
    finally:
        check.close()


def test_embeddings_blank_model_env_falls_back_to_default(monkeypatch):
    from secrag import DEFAULT_EMBED_MODEL, DEFAULT_RERANK_MODEL
    from secrag.embeddings import LocalEmbedder, LocalReranker

    for blank in ("", "   ", "\t\n"):
        monkeypatch.setenv("SECRAG_EMBED_MODEL", blank)
        monkeypatch.setenv("SECRAG_RERANK_MODEL", blank)
        assert LocalEmbedder().model_name == DEFAULT_EMBED_MODEL
        assert LocalReranker().model_name == DEFAULT_RERANK_MODEL
        assert LocalEmbedder(model_name=blank).model_name == DEFAULT_EMBED_MODEL
        assert LocalReranker(model_name=blank).model_name == DEFAULT_RERANK_MODEL

    monkeypatch.setenv("SECRAG_EMBED_MODEL", "  BAAI/bge-small-en-v1.5  ")
    monkeypatch.setenv("SECRAG_RERANK_MODEL", "  jinaai/jina-reranker-v2-base-multilingual  ")
    assert LocalEmbedder().model_name == "BAAI/bge-small-en-v1.5"
    assert LocalEmbedder(model_name="   ").model_name == "BAAI/bge-small-en-v1.5"
    assert LocalReranker().model_name == "jinaai/jina-reranker-v2-base-multilingual"
    assert LocalReranker(model_name="   ").model_name == "jinaai/jina-reranker-v2-base-multilingual"


def test_phase3_parsers_hackerone_trickest_ghsa_semgrep():
    from secrag.chunker import (
        parse_ghsa_json,
        parse_hackerone_report_md,
        parse_semgrep_yaml,
        parse_trickest_cve_md,
    )

    h1_md = """# Account Takeover via OAuth redirect_uri Path Traversal

| | |
|---|---|
| **Report ID** | [1234567](https://hackerone.com/reports/1234567) |
| **Program** | [Acme Corp](../by-program/acme.md) |
| **Severity** | Critical — CVSS 9.3 |
| **Weakness** | [Improper Authentication](../by-weakness/improper-authentication.md) |
| **Bounty** | $15,000 |
| **Resolution** | Resolved |

## Vulnerability Details
Using `/oauth/callback/..%2f..%2fredirect?url=https://attacker.tld` leaks the authorization code for CVE-2025-11111 via Referer header and allows full account takeover.
"""
    h1 = parse_hackerone_report_md(h1_md, "1234567.md")
    assert h1 is not None
    assert h1["category"] == "writeups"
    assert h1["is_high_signal"] is True
    assert h1["url"] == "https://hackerone.com/reports/1234567"
    assert "CVE-2025-11111" in h1["cves"]

    trickest_with_poc = """### [CVE-2024-3094](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-3094)
![](https://img.shields.io/static/v1?label=Product&message=Linux&color=blue)
### Description
Backdoor in xz-utils liblzma affecting OpenSSH authentication.
#### Github
- https://github.com/example/CVE-2024-3094-poc
"""
    tr = parse_trickest_cve_md(trickest_with_poc, "2024/CVE-2024-3094.md")
    assert tr is not None
    assert tr["cves"] == ["CVE-2024-3094"]
    assert "img.shields.io" not in tr["full_text"]
    assert parse_trickest_cve_md("### CVE-2024-0001\nNo poc links here.", "2024/CVE-2024-0001.md") is None

    ghsa = parse_ghsa_json(
        {
            "id": "GHSA-aaaa-bbbb-cccc",
            "aliases": ["CVE-2025-22222"],
            "summary": "Next.js middleware authorization bypass",
            "details": "Crafted x-middleware-subrequest header bypasses middleware auth checks.",
            "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-285"]},
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "next"},
                    "ranges": [{"events": [{"introduced": "14.0.0"}, {"fixed": "14.2.25"}]}],
                }
            ],
        },
        "advisories/github-reviewed/2025/03/GHSA-aaaa-bbbb-cccc/GHSA-aaaa-bbbb-cccc.json",
    )
    assert ghsa is not None
    assert ghsa["is_high_signal"] is True
    assert ghsa["cves"] == ["CVE-2025-22222"]
    assert "`npm:next`" in ghsa["full_text"]

    sg = parse_semgrep_yaml(
        """rules:
  - id: express-ssrf
    severity: WARNING
    message: User input flows into outbound HTTP request causing SSRF.
    metadata:
      category: security
      cwe: ["CWE-918: SSRF"]
      vulnerability_class: ["Server-Side Request Forgery"]
    pattern: axios.get($REQ.query.$X)
""",
        "javascript/express/security/audit/express-ssrf.yaml",
    )
    assert sg is not None
    assert sg["category"] == "detection"
    assert "axios.get" in sg["full_text"]


def test_dual_lane_tactical_ranking_prevents_cve_stubs_drowning_bounty_writeups(tmp_path):
    """Unfiltered technique queries must prioritize deep playbooks & HackerOne writeups
    over generic CVE catalog stubs, while explicit CVE queries still rank CVEs first."""
    store = KnowledgeStore(data_dir=tmp_path)
    embedder = _DummyEmbedder()

    # Insert 6 CVE catalog stubs matching "oauth redirect account takeover"
    for i in range(6):
        txt = f"CVE-2025-100{i} OAuth redirect_uri account takeover vulnerability in plugin {i}"
        store.upsert_document(
            source="cvelist-v5",
            category="cve",
            rel_path=f"cves/2025/CVE-2025-100{i}.json",
            title=f"CVE-2025-100{i}",
            url="",
            tags=["cve"],
            cves=[f"CVE-2025-100{i}"],
            full_text=txt,
            sections_with_chunks=[(f"CVE-2025-100{i}", f"CVEListV5 > CVE-2025-100{i}", txt, [txt])],
        )
    # Insert 2 deep tactical sources: PortSwigger Lab + HackerOne Disclosed Report
    ps_txt = "OAuth redirect_uri path traversal and open redirect chaining for account takeover."
    store.upsert_document(
        source="portswigger-labs",
        category="web",
        rel_path="oauth-ato.md",
        title="OAuth Account Takeover via Redirect",
        url="",
        tags=["portswigger", "oauth"],
        cves=[],
        full_text=ps_txt,
        sections_with_chunks=[("OAuth ATO", "PortSwigger > OAuth > Redirect", ps_txt, [ps_txt])],
    )
    h1_txt = "HackerOne disclosed chain: OAuth redirect_uri bypass leaking code for account takeover."
    store.upsert_document(
        source="hackerone-disclosed",
        category="writeups",
        rel_path="999999.md",
        title="H1 #999999: OAuth ATO",
        url="",
        tags=["hackerone", "oauth"],
        cves=[],
        full_text=h1_txt,
        sections_with_chunks=[("H1 OAuth", "HackerOne > OAuth > ATO", h1_txt, [h1_txt])],
    )
    store.conn.commit()

    vec_idx = store.open_writable_vector_index()
    for batch in store.iter_unembedded_chunks(batch_size=32):
        ids = [cid for cid, _ in batch]
        vecs = embedder.embed_documents([t for _, t in batch])
        vec_idx.add(np.asarray(ids, dtype=np.uint64), vecs.astype(np.float16))
        store.mark_chunks_embedded(ids)
    store.save_vector_index_atomic(vec_idx)

    retr = HybridRetriever(store=store, embedder=embedder, reranker=None)
    retr.reranker.enabled = False

    # 1. Unfiltered technique query: tactical sources lead and raw CVE stubs capped at <= 1
    res = retr.search("OAuth redirect_uri account takeover", top_k=5)
    top_sources = [r["source"] for r in res["results"]]
    assert set(top_sources[:2]) == {"portswigger-labs", "hackerone-disclosed"}
    assert sum(1 for s in top_sources if s == "cvelist-v5") <= 1

    # 2. Explicit CVE query: returns the exact CVE first
    cve_res = retr.search("CVE-2025-1003 OAuth redirect_uri", top_k=3)
    assert cve_res["results"][0]["title"] == "CVE-2025-1003"
    assert cve_res["intent"] == "cve"

    # 3. Intent classification + security synonym expansion + cross-source diversity
    from secrag.retriever import classify_query_intent
    from secrag.storage import expand_fts5_synonyms

    assert classify_query_intent("single-packet race condition coupon") == "bounty"
    assert classify_query_intent("Next.js middleware npm package.json") == "whitebox"
    assert classify_query_intent("AWS IAM Cognito EKS RBAC") == "cloud"
    assert classify_query_intent("ADCS ESC8 Kerberos delegation") == "ad"
    assert classify_query_intent("WAF filter bypass without underscores") == "bypass"
    assert classify_query_intent("anything", focus="bounty") == "bounty"
    assert "idor" in expand_fts5_synonyms(["BOLA", "api"])
    assert "takeover" in expand_fts5_synonyms(["ATO", "oauth"])
    store.close()


def test_secrag_stage1c_and_fk_indexes_query_plans(tmp_path):
    """R2-SECRAG-01 & R2-SECRAG-02: Stage 1c and FK cascades use indexes, never full table scans."""
    from secrag.retriever import HybridRetriever

    store = KnowledgeStore(data_dir=tmp_path)
    doc_id, _, _ = store.upsert_document(
        source="cisa-kev",
        category="cve",
        rel_path="CVE-2024-55555.md",
        title="CVE-2024-55555",
        url="",
        tags=["kev"],
        cves=["CVE-2024-55555"],
        full_text="CVE-2024-55555 remote code execution advisory.",
        sections_with_chunks=[
            (
                "Summary",
                "KEV > CVE-2024-55555",
                "CVE-2024-55555 remote code execution advisory.",
                ["CVE-2024-55555 remote code execution advisory."],
            )
        ],
        cve_entries=[("CVE-2024-55555", "CRITICAL", True, "RCE in target service")],
    )
    store.conn.commit()

    # 1. Both indexes exist in schema.
    idx_names = {
        r["name"]
        for r in store.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'"
        ).fetchall()
    }
    assert "idx_chunks_section" in idx_names
    assert "idx_cve_doc" in idx_names

    sec_row = store.conn.execute(
        "SELECT id FROM sections WHERE doc_id = ? LIMIT 1", (doc_id,)
    ).fetchone()
    assert sec_row is not None
    sec_id = int(sec_row["id"])

    def plan_details(sql: str, params: tuple) -> str:
        rows = store.conn.execute(f"EXPLAIN QUERY PLAN {sql}", params).fetchall()
        return " | ".join(str(r["detail"]) for r in rows)

    # 2. Stage 1c query uses an index with idx_chunks_section present.
    stage1c_sql = "SELECT id FROM chunks WHERE doc_id = ? AND section_id = ? ORDER BY id ASC LIMIT 1"
    p_stage1c = plan_details(stage1c_sql, (doc_id, sec_id))
    assert "SEARCH chunks USING" in p_stage1c and "SCAN" not in p_stage1c, p_stage1c

    # 3. FK cascade lookups on chunks(section_id) and cve_index(doc_id) use their indexes.
    p_sec = plan_details("SELECT id FROM chunks WHERE section_id = ?", (sec_id,))
    assert "idx_chunks_section" in p_sec and "SCAN" not in p_sec, p_sec

    p_cve = plan_details("SELECT cve_id FROM cve_index WHERE doc_id = ?", (doc_id,))
    assert "idx_cve_doc" in p_cve and "SCAN" not in p_cve, p_cve

    # 4. End-to-end HybridRetriever Stage 1c search returns the CVE document.
    retr = HybridRetriever(store=store, embedder=_DummyEmbedder(), reranker=None)
    retr.reranker.enabled = False
    res = retr.search("CVE-2024-55555", top_k=3)
    assert res["results"] and res["results"][0]["title"] == "CVE-2024-55555"

    # 5. Even on a legacy read-only DB without idx_chunks_section, Stage 1c still seeks via idx_chunks_doc.
    store.conn.execute("DROP INDEX idx_chunks_section")
    store.conn.commit()
    legacy_ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    try:
        rows = legacy_ro.conn.execute(f"EXPLAIN QUERY PLAN {stage1c_sql}", (doc_id, sec_id)).fetchall()
        p_legacy = " | ".join(str(r["detail"]) for r in rows)
        assert "idx_chunks_doc" in p_legacy and "SCAN" not in p_legacy, p_legacy
    finally:
        legacy_ro.close()

    # Re-create index via _init_schema and verify cascading deletes work cleanly.
    store._init_schema()
    store.conn.execute("DELETE FROM sections WHERE id = ?", (sec_id,))
    assert store.conn.execute("SELECT COUNT(*) FROM chunks WHERE section_id = ?", (sec_id,)).fetchone()[0] == 0
    store.conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
    assert store.conn.execute("SELECT COUNT(*) FROM cve_index WHERE doc_id = ?", (doc_id,)).fetchone()[0] == 0
    store.conn.commit()
    store.close()


def test_secrag_stage1c_respects_category_filter(tmp_path):
    """R3-SECRAG-01: Stage 1c CVE lookup must respect explicit category filters."""
    from secrag.retriever import HybridRetriever

    store = KnowledgeStore(data_dir=tmp_path)
    store.upsert_document(
        source="cisa-kev",
        category="cve",
        rel_path="CVE-2024-3094.md",
        title="CVE-2024-3094 KEV Advisory",
        url="",
        tags=["kev"],
        cves=["CVE-2024-3094"],
        full_text="CVE-2024-3094 XZ Utils backdoor advisory.",
        sections_with_chunks=[
            (
                "Summary",
                "KEV > CVE-2024-3094",
                "CVE-2024-3094 XZ Utils backdoor advisory.",
                ["CVE-2024-3094 XZ Utils backdoor advisory."],
            )
        ],
        cve_entries=[("CVE-2024-3094", "CRITICAL", True, "XZ Utils backdoor")],
    )
    store.upsert_document(
        source="vulhub-pocs",
        category="exploits",
        rel_path="CVE-2024-3094-poc.md",
        title="CVE-2024-3094 Exploit PoC",
        url="",
        tags=["poc"],
        cves=["CVE-2024-3094"],
        full_text="CVE-2024-3094 exploit reproduction steps.",
        sections_with_chunks=[
            (
                "Exploit",
                "Vulhub > CVE-2024-3094",
                "CVE-2024-3094 exploit reproduction steps.",
                ["CVE-2024-3094 exploit reproduction steps."],
            )
        ],
        cve_entries=[("CVE-2024-3094", "CRITICAL", False, "XZ Utils PoC")],
    )
    store.conn.commit()

    retr = HybridRetriever(store=store, embedder=_DummyEmbedder(), reranker=None)
    retr.reranker.enabled = False

    # Explicit category="exploits" must return only exploits, never leaking cve docs.
    res_exp = retr.search("CVE-2024-3094", category="exploits", top_k=5)
    assert res_exp["results"], "expected exploit match"
    assert all(r["category"] == "exploits" for r in res_exp["results"]), res_exp["results"]
    assert res_exp["results"][0]["title"] == "CVE-2024-3094 Exploit PoC"

    # Explicit category with zero matching docs must return empty results.
    res_det = retr.search("CVE-2024-3094", category="detection", top_k=5)
    assert res_det["results"] == [], res_det["results"]

    # Unfiltered query still surfaces KEV advisory.
    res_all = retr.search("CVE-2024-3094", top_k=5)
    assert any(r["category"] == "cve" for r in res_all["results"])

    store.close()


def test_classify_query_intent_word_boundaries_and_mobile():
    """Phase 1: short keywords use word boundaries and mobile queries route to mobile."""
    from secrag.retriever import classify_query_intent

    # Substring false matches must not trigger wrong intents:
    # "TrustedUriValidator" contains "ato", "source" contains "rce", "requests" contains "sts".
    assert (
        classify_query_intent("iOS TrustedUriValidator suffix URL validation audible deeplink WebView")
        == "mobile"
    )
    assert classify_query_intent("Android exported activity intent redirection WebView file theft") == "mobile"
    assert classify_query_intent("source code review of custom serializer") == "whitebox"
    assert classify_query_intent("HTTP requests parsing edge cases") == "tactical"
    assert (
        classify_query_intent("subdomain takeover CloudFront dangling CNAME ACM certificate validation")
        == "cloud"
    )
    assert classify_query_intent("GHSA-7r7x-4c4q-c4qf next-auth state pkce") == "cve"
    assert classify_query_intent("generic query", focus="mobile") == "mobile"


def test_lookup_cve_accepts_ghsa_and_cross_resolves_linked_cve(tmp_path):
    """Phase 1: lookup_cve accepts GHSA-* via FTS5 (existing DBs) and cve_index, cross-resolving linked CVEs."""
    store = KnowledgeStore(data_dir=tmp_path)
    doc_ghsa, _, _ = store.upsert_document(
        source="ghsa-advisories",
        category="cve",
        rel_path="advisories/GHSA-7r7x-4c4q-c4qf.json",
        title="GHSA-7R7X-4C4Q-C4QF (CVE-2023-27490): Missing state and PKCE checks",
        url="https://github.com/advisories/GHSA-7r7x-4c4q-c4qf",
        tags=["ghsa", "npm", "next-auth"],
        cves=["CVE-2023-27490"],
        full_text="GHSA-7R7X-4C4Q-C4QF affects next-auth with missing state, nonce and PKCE validation.",
        sections_with_chunks=[
            (
                "Summary",
                "GHSA > GHSA-7R7X-4C4Q-C4QF",
                "GHSA-7R7X-4C4Q-C4QF affects next-auth with missing state, nonce and PKCE validation.",
                ["GHSA-7R7X-4C4Q-C4QF affects next-auth with missing state, nonce and PKCE validation."],
            )
        ],
        cve_entries=[("CVE-2023-27490", "high", False, "next-auth OAuth state/PKCE bypass")],
    )
    store.upsert_document(
        source="cisa-kev",
        category="cve",
        rel_path="kev/CVE-2023-27490.md",
        title="CISA KEV: CVE-2023-27490",
        url="",
        tags=["kev"],
        cves=["CVE-2023-27490"],
        full_text="CVE-2023-27490 actively exploited.",
        sections_with_chunks=[
            ("KEV", "KEV > CVE-2023-27490", "CVE-2023-27490 actively exploited.", ["CVE-2023-27490 actively exploited."])
        ],
        cve_entries=[("CVE-2023-27490", "CRITICAL", True, "Actively exploited OAuth bypass")],
    )
    store.upsert_document(
        source="vulhub-pocs",
        category="exploits",
        rel_path="vulhub/CVE-2023-27490.md",
        title="Vulhub PoC for CVE-2023-27490",
        url="",
        tags=["poc"],
        cves=["CVE-2023-27490"],
        full_text="Reproduction steps for CVE-2023-27490.",
        sections_with_chunks=[
            ("PoC", "Vulhub > CVE-2023-27490", "Reproduction steps for CVE-2023-27490.", ["Reproduction steps for CVE-2023-27490."])
        ],
        cve_entries=[("CVE-2023-27490", "high", False, "Vulhub PoC")],
    )
    store.conn.commit()

    # 1. Freshly indexed GHSA row is present in cve_index and cross-resolves KEV + Vulhub.
    res = store.lookup_cve("ghsa-7r7x-4c4q-c4qf")
    assert res["cve_id"] == "GHSA-7R7X-4C4Q-C4QF"
    assert res["is_kev"] is True
    assert "CVE-2023-27490" in res["linked_cves"]
    sources = {m["source"] for m in res["matches"]}
    assert {"ghsa-advisories", "cisa-kev", "vulhub-pocs"} <= sources

    # 2. Simulate pre-Phase-1 DB where GHSA is absent from cve_index (only in FTS5):
    store.conn.execute("DELETE FROM cve_index WHERE cve_id = 'GHSA-7R7X-4C4Q-C4QF'")
    store.conn.commit()
    res_legacy = store.lookup_cve("GHSA-7r7x-4c4q-c4qf")
    assert res_legacy["is_kev"] is True
    assert "CVE-2023-27490" in res_legacy["linked_cves"]
    assert any(m["doc_id"] == doc_ghsa for m in res_legacy["matches"])
    assert any(m["source"] == "cisa-kev" for m in res_legacy["matches"])

    # 3. Category filter applies cleanly to both direct GHSA match and cross-resolved CVE rows.
    res_cve_only = store.lookup_cve("GHSA-7r7x-4c4q-c4qf", category="cve")
    assert all(m["category"] == "cve" for m in res_cve_only["matches"])
    assert not any(m["source"] == "vulhub-pocs" for m in res_cve_only["matches"])

    store.close()


def test_stage1c_injects_ghsa_and_doc_first_diversity(tmp_path):
    """Phase 1: Stage 1c injects GHSA-* advisories, ranks GHSA above trickest stub, and prefers distinct docs."""
    from secrag.retriever import HybridRetriever

    store = KnowledgeStore(data_dir=tmp_path)
    # Multi-section doc that previously occupied 2 slots in Top-5
    store.upsert_document(
        source="hacktricks",
        category="web",
        rel_path="cache-poisoning.md",
        title="Cache Poisoning Guide",
        url="",
        tags=["web"],
        cves=[],
        full_text="CloudFront cache poisoning unkeyed header CPDoS.",
        sections_with_chunks=[
            ("Intro", "HackTricks > Cache Poisoning > Intro", "CloudFront cache poisoning unkeyed header CPDoS intro.", ["CloudFront cache poisoning unkeyed header CPDoS intro."]),
            ("Bypass", "HackTricks > Cache Poisoning > Bypass", "CloudFront cache poisoning unkeyed header CPDoS bypass.", ["CloudFront cache poisoning unkeyed header CPDoS bypass."]),
        ],
    )
    for i in range(4):
        store.upsert_document(
            source="hackerone-disclosed" if i < 2 else "portswigger-labs",
            category="writeups" if i < 2 else "web",
            rel_path=f"doc-{i}.md",
            title=f"Distinct Cache Poisoning Writeup {i}",
            url="",
            tags=["web"],
            cves=[],
            full_text=f"CloudFront cache poisoning unkeyed header CPDoS variant {i}.",
            sections_with_chunks=[
                (f"S{i}", f"Writeup {i}", f"CloudFront cache poisoning unkeyed header CPDoS variant {i}.", [f"CloudFront cache poisoning unkeyed header CPDoS variant {i}."]),
            ],
        )
    # GHSA + Trickest stub for CVE ranking check
    store.upsert_document(
        source="trickest-cve",
        category="cve",
        rel_path="CVE-2024-45801.md",
        title="Trickest PoC: CVE-2024-45801",
        url="",
        tags=["cve"],
        cves=["CVE-2024-45801"],
        full_text="CVE-2024-45801 DOMPurify mutation XSS links.",
        sections_with_chunks=[
            ("PoC", "Trickest > CVE-2024-45801", "CVE-2024-45801 DOMPurify mutation XSS links.", ["CVE-2024-45801 DOMPurify mutation XSS links."]),
        ],
        cve_entries=[("CVE-2024-45801", "medium", False, "Trickest stub")],
    )
    store.upsert_document(
        source="ghsa-advisories",
        category="cve",
        rel_path="GHSA-mmhx-hmjr-r674.json",
        title="GHSA-MMHX-HMJR-R674 (CVE-2024-45801): DOMPurify mutation XSS",
        url="",
        tags=["ghsa", "npm", "dompurify"],
        cves=["CVE-2024-45801"],
        full_text="GHSA-MMHX-HMJR-R674 CVE-2024-45801 DOMPurify mutation XSS technical advisory.",
        sections_with_chunks=[
            ("Advisory", "GHSA > GHSA-MMHX-HMJR-R674", "GHSA-MMHX-HMJR-R674 CVE-2024-45801 DOMPurify mutation XSS technical advisory.", ["GHSA-MMHX-HMJR-R674 CVE-2024-45801 DOMPurify mutation XSS technical advisory."]),
        ],
        cve_entries=[("CVE-2024-45801", "medium", False, "DOMPurify advisory")],
    )
    store.conn.commit()

    retr = HybridRetriever(store=store, embedder=_DummyEmbedder(), reranker=None)
    retr.reranker.enabled = False

    # 1. Distinct-doc-first fills all 5 slots with 5 unique documents.
    res_div = retr.search("CloudFront cache poisoning unkeyed header CPDoS", top_k=5)
    assert len(res_div["results"]) == 5
    assert len({r["doc_id"] for r in res_div["results"]}) == 5

    # 2. GHSA query surfaces ghsa-advisories ahead of trickest-cve stub.
    res_ghsa = retr.search("GHSA-mmhx-hmjr-r674 DOMPurify mutation XSS", top_k=5)
    assert res_ghsa["intent"] == "cve"
    assert res_ghsa["results"][0]["source"] == "ghsa-advisories"
    store.close()


def test_recency_boost_prefers_newer_cve_on_close_scores():
    """Phase 1: _cve_recency_boost favors 2024+ CVEs without overwhelming semantic scores."""
    from secrag.retriever import _cve_recency_boost

    assert _cve_recency_boost("CVE-2026-41238", "") == 0.03
    assert _cve_recency_boost("CVE-2025-12345", "") == 0.03
    assert _cve_recency_boost("CVE-2024-45801", "") == 0.02
    assert _cve_recency_boost("CVE-2019-10001", "CVE-2020-11111") == 0.0
    assert _cve_recency_boost("", "Advisory for CVE-2025-99999") == 0.03


def test_fts5_synonyms_cover_cpdos_mxss_deeplink_oidc():
    """Phase 1: SECURITY_SYNONYMS expands modern bug-bounty and mobile shorthand terms."""
    from secrag.storage import expand_fts5_synonyms

    assert "poisoning" in expand_fts5_synonyms(["cpdos"])
    assert "mutation" in expand_fts5_synonyms(["mxss"])
    assert "webview" in expand_fts5_synonyms(["deeplink"])
    assert "openid" in expand_fts5_synonyms(["oidc"])
    assert "smuggling" in expand_fts5_synonyms(["cl.te"])


def test_versions_semver_prerelease_and_multi_range():
    """Phase 2: versions.py handles SemVer, pre-releases, multi-branch ranges, and GHSA markdown parsing."""
    from secrag.versions import (
        compare_versions,
        normalize_ecosystem,
        parse_ghsa_affected_markdown,
        version_in_range,
    )

    assert normalize_ecosystem("NodeJS") == "npm"
    assert normalize_ecosystem("golang") == "go"
    assert normalize_ecosystem("https://registry.npmjs.org") == "npm"

    assert compare_versions("v4.20.0", "4.20.1") == -1
    assert compare_versions("3.1.3-rc.1", "3.1.3") == -1
    assert compare_versions("3.1.3.Final", "3.1.3") == 0
    assert compare_versions("1.2.0", "1.2") == 0
    assert compare_versions("1.2.3.post1", "1.2.3") == 1
    assert compare_versions("unspecified", "1.0.0") is None

    assert version_in_range("4.20.0", "0", "4.20.1", "") is True
    assert version_in_range("4.20.1", "0", "4.20.1", "") is False
    assert version_in_range("3.1.3-rc.1", "3.0.0", "3.1.3", "") is True
    assert version_in_range("2.5.5", "3.0.0", "3.1.3", "") is False
    assert version_in_range("1.5.0", "1.0.0", "", "1.5.0") is True
    assert version_in_range("1.5.1", "1.0.0", "", "1.5.0") is False
    assert version_in_range("not-a-version", "0", "1.0.0", "") is None

    md = (
        "# GHSA-MMHX-HMJR-R674 (CVE-2024-45801): DOMPurify prototype pollution\n"
        "Severity: moderate | CWE: CWE-1321\n\n"
        "### Affected Packages\n"
        "- `npm:dompurify` (>=0, fixed:2.5.4, >=3.0.0, fixed:3.1.3)\n"
        "\n### Details\nDetails text."
    )
    rows = parse_ghsa_affected_markdown(
        md, "GHSA-MMHX-HMJR-R674 (CVE-2024-45801): DOMPurify prototype pollution", "CVE-2024-45801"
    )
    assert len(rows) == 2
    assert rows[0][0] == "GHSA-MMHX-HMJR-R674"
    assert rows[0][1] == "CVE-2024-45801"
    assert rows[0][2] == "npm"
    assert rows[0][3] == "dompurify"
    assert (rows[0][4], rows[0][5]) == ("0", "2.5.4")
    assert (rows[1][4], rows[1][5]) == ("3.0.0", "3.1.3")
    assert rows[0][7] == "medium"


def test_advisory_packages_upsert_backfill_cascade_and_check_package(tmp_path):
    """Phase 2: advisory_packages supports upsert, offline backfill idempotency, cascade, index plan, and multi-branch check."""
    store = KnowledgeStore(data_dir=tmp_path)
    ghsa_md = (
        "# GHSA-MMHX-HMJR-R674 (CVE-2024-45801): DOMPurify mXSS\n"
        "Severity: high | CWE: CWE-79\n\n"
        "### Affected Packages\n"
        "- `npm:dompurify` (>=0, fixed:2.5.4, >=3.0.0, fixed:3.1.3)\n"
    )
    # 1. Insert GHSA doc WITHOUT package_entries to simulate pre-Phase-2 DB, plus a KEV row for CVE-2024-45801.
    store.upsert_document(
        source="ghsa-advisories",
        category="cve",
        rel_path="advisories/GHSA-mmhx-hmjr-r674.json",
        title="GHSA-MMHX-HMJR-R674 (CVE-2024-45801): DOMPurify mXSS",
        url="https://github.com/advisories/GHSA-mmhx-hmjr-r674",
        tags=["ghsa", "high", "npm", "dompurify"],
        cves=["CVE-2024-45801"],
        full_text=ghsa_md,
        sections_with_chunks=[("Summary", "GHSA > npm > dompurify", ghsa_md, [ghsa_md])],
        cve_entries=[("CVE-2024-45801", "high", False, "DOMPurify mXSS")],
    )
    store.upsert_document(
        source="cisa-kev",
        category="cve",
        rel_path="kev/CVE-2024-45801.md",
        title="CISA KEV: CVE-2024-45801",
        url="",
        tags=["kev"],
        cves=["CVE-2024-45801"],
        full_text="CVE-2024-45801 KEV entry.",
        sections_with_chunks=[("KEV", "KEV > CVE-2024-45801", "CVE-2024-45801 KEV entry.", ["CVE-2024-45801 KEV entry."])],
        cve_entries=[("CVE-2024-45801", "high", True, "Actively exploited")],
    )
    # Namespaced Maven package inserted directly with package_entries
    store.upsert_document(
        source="ghsa-advisories",
        category="cve",
        rel_path="advisories/GHSA-jfh8-c2jp-5v3q.json",
        title="GHSA-JFH8-C2JP-5V3Q (CVE-2021-44228): Log4Shell",
        url="",
        tags=["ghsa", "critical", "maven"],
        cves=["CVE-2021-44228"],
        full_text="Log4Shell advisory.",
        sections_with_chunks=[("Summary", "GHSA > maven > log4j-core", "Log4Shell advisory.", ["Log4Shell advisory."])],
        cve_entries=[("CVE-2021-44228", "critical", True, "Log4Shell")],
        package_entries=[
            ("GHSA-JFH8-C2JP-5V3Q", "CVE-2021-44228", "Maven", "org.apache.logging.log4j:log4j-core", "2.0", "2.15.0", "", "critical", "Log4Shell"),
        ],
    )
    store.conn.commit()

    # Backfill offline and confirm idempotency
    added1 = store.backfill_advisory_packages()
    assert added1 == 2
    added2 = store.backfill_advisory_packages()
    assert added2 == 0

    # Multi-branch range verification:
    # 3.1.2 is vulnerable (second branch); 2.5.5 is patched (between branches); 3.1.3 is patched.
    v_vuln = store.check_package("dompurify", "3.1.2", ecosystem="npm")
    assert v_vuln["vulnerable_count"] == 1
    assert v_vuln["patched_count"] == 0
    assert v_vuln["vulnerable"][0]["advisory_id"] == "GHSA-MMHX-HMJR-R674"
    assert v_vuln["vulnerable"][0]["fixed"] == "3.1.3"
    assert v_vuln["vulnerable"][0]["is_kev"] is True

    v_gap = store.check_package("dompurify", "2.5.5", ecosystem="npm")
    assert v_gap["vulnerable_count"] == 0
    assert v_gap["patched_count"] == 1

    v_fixed = store.check_package("dompurify", "3.1.3", ecosystem="npm")
    assert v_fixed["vulnerable_count"] == 0
    assert v_fixed["patched_count"] == 1

    # Ecosystem filter excludes wrong ecosystem
    v_wrong_eco = store.check_package("dompurify", "3.1.2", ecosystem="pypi")
    assert v_wrong_eco["vulnerable_count"] == 0

    # Short-name suffix lookup finds Maven group:artifact
    v_log4j = store.check_package("log4j-core", "2.14.1", ecosystem="maven")
    assert v_log4j["vulnerable_count"] == 1
    assert v_log4j["vulnerable"][0]["cve_id"] == "CVE-2021-44228"

    # EXPLAIN QUERY PLAN must use idx_adv_pkg_norm
    plan = " ".join(
        str(r["detail"])
        for r in store.conn.execute(
            "EXPLAIN QUERY PLAN SELECT doc_id FROM advisory_packages WHERE package_norm = 'dompurify' AND ecosystem = 'npm'"
        ).fetchall()
    )
    assert "idx_adv_pkg_norm" in plan, plan

    # Re-upserting with updated content cascades old advisory_packages rows cleanly without duplicates
    store.upsert_document(
        source="ghsa-advisories",
        category="cve",
        rel_path="advisories/GHSA-jfh8-c2jp-5v3q.json",
        title="GHSA-JFH8-C2JP-5V3Q (CVE-2021-44228): Log4Shell updated",
        url="",
        tags=["ghsa", "critical", "maven"],
        cves=["CVE-2021-44228"],
        full_text="Log4Shell updated advisory.",
        sections_with_chunks=[("Summary", "GHSA > maven > log4j-core", "Log4Shell updated advisory.", ["Log4Shell updated advisory."])],
        cve_entries=[("CVE-2021-44228", "critical", True, "Log4Shell")],
        package_entries=[
            ("GHSA-JFH8-C2JP-5V3Q", "CVE-2021-44228", "Maven", "org.apache.logging.log4j:log4j-core", "2.0", "2.17.1", "", "critical", "Log4Shell"),
        ],
    )
    store.conn.commit()
    cnt = store.conn.execute(
        "SELECT COUNT(*) FROM advisory_packages WHERE advisory_id = 'GHSA-JFH8-C2JP-5V3Q'"
    ).fetchone()[0]
    assert cnt == 1
    assert store.stats()["advisory_packages"] == 3

    # Legacy read-only DB without advisory_packages table degrades cleanly without crashing
    store.conn.execute("DROP TABLE advisory_packages")
    store.conn.commit()
    store.close()
    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    res_legacy = ro.check_package("dompurify", "3.1.2")
    assert res_legacy["vulnerable_count"] == 0
    assert ro.stats()["advisory_packages"] == 0
    ro.close()


def test_parse_ghsa_and_cve5_emit_structured_package_entries():
    """Phase 2: parse_ghsa_json and parse_cve_v5_json both emit structured package_entries."""
    from secrag.chunker import parse_cve_v5_json, parse_ghsa_json

    ghsa_parsed = parse_ghsa_json(
        {
            "id": "GHSA-7r7x-4c4q-c4qf",
            "aliases": ["CVE-2023-27490"],
            "summary": "Missing state and PKCE checks",
            "details": "OAuth state/PKCE bypass in next-auth before 4.20.1.",
            "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-352"]},
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "next-auth"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.20.1"}]}],
                }
            ],
        },
        "advisories/GHSA-7r7x-4c4q-c4qf.json",
    )
    assert ghsa_parsed is not None
    assert ghsa_parsed["package_entries"] == [
        ("GHSA-7R7X-4C4Q-C4QF", "CVE-2023-27490", "npm", "next-auth", "0", "4.20.1", "", "high", "Missing state and PKCE checks")
    ]

    cve5_parsed = parse_cve_v5_json(
        {
            "cveMetadata": {"state": "PUBLISHED", "cveId": "CVE-2025-29927"},
            "containers": {
                "cna": {
                    "title": "Next.js Middleware Authorization Bypass",
                    "descriptions": [{"lang": "en", "value": "Next.js allows bypassing middleware authorization checks via x-middleware-subrequest header."}],
                    "affected": [
                        {
                            "vendor": "vercel",
                            "product": "next.js",
                            "packageName": "next",
                            "collectionURL": "https://registry.npmjs.org",
                            "versions": [
                                {"version": "15.0.0", "lessThan": "15.2.3", "status": "affected"},
                            ],
                        }
                    ],
                    "metrics": [{"cvssV3_1": {"baseScore": 9.1, "baseSeverity": "CRITICAL"}}],
                }
            },
        },
        "cves/2025/29xxx/CVE-2025-29927.json",
    )
    assert cve5_parsed is not None
    assert cve5_parsed["package_entries"] == [
        ("CVE-2025-29927", "CVE-2025-29927", "npm", "next", "15.0.0", "15.2.3", "", "critical", "Next.js Middleware Authorization Bypass")
    ]


def test_mcp_kb_check_package_tool_and_readonly_annotation(tmp_path, monkeypatch):
    """Phase 2: kb_check_package MCP tool is registered read-only and formats vulnerable/patched results."""
    import secrag.server as srv

    store = KnowledgeStore(data_dir=tmp_path)
    store.upsert_document(
        source="ghsa-advisories",
        category="cve",
        rel_path="advisories/GHSA-7r7x-4c4q-c4qf.json",
        title="GHSA-7R7X-4C4Q-C4QF (CVE-2023-27490): Missing state/PKCE checks",
        url="",
        tags=["ghsa", "npm", "next-auth"],
        cves=["CVE-2023-27490"],
        full_text="Missing state/PKCE checks in next-auth.",
        sections_with_chunks=[("Summary", "GHSA > npm > next-auth", "Missing state/PKCE checks.", ["Missing state/PKCE checks."])],
        cve_entries=[("CVE-2023-27490", "high", False, "OAuth bypass")],
        package_entries=[
            ("GHSA-7R7X-4C4Q-C4QF", "CVE-2023-27490", "npm", "next-auth", "0", "4.20.1", "", "high", "Missing state/PKCE checks"),
        ],
    )
    store.conn.commit()
    store.close()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    monkeypatch.setattr(srv, "_store", ro)
    try:
        out_vuln = srv.kb_check_package("next-auth", "4.20.0", "npm")
        assert "Vulnerable advisories: **1**" in out_vuln
        assert "GHSA-7R7X-4C4Q-C4QF" in out_vuln
        assert "source: `ghsa-advisories`" in out_vuln
        assert "fixed:4.20.1" in out_vuln

        out_safe = srv.kb_check_package("next-auth", "4.24.11", "npm")
        assert "Vulnerable advisories: **0**" in out_safe
        assert "Patched / not affected: **1**" in out_safe

        # Verify READONLY_ANNOTATIONS registered on kb_check_package
        tools = srv.mcp._tool_manager.list_tools() if hasattr(srv.mcp, "_tool_manager") else []
        pkg_tools = [t for t in tools if t.name == "kb_check_package"]
        if pkg_tools:
            ann = pkg_tools[0].annotations
            assert getattr(ann, "read_only_hint", getattr(ann, "readOnlyHint", False)) is True
            assert getattr(ann, "destructive_hint", getattr(ann, "destructiveHint", True)) is False
    finally:
        ro.close()


def test_ingest_incremental_source_selection_and_backfill_flag(tmp_path, monkeypatch):
    """Phase 2: new sources registered consistently and --backfill-packages runs offline."""
    import sys
    import secrag.ingest as ing
    import secrag.server as srv

    src_names = {name for name, _, _ in ing.SOURCES}
    assert {"web-research", "mobile-security"} <= src_names
    assert {"web-research", "mobile-security"} <= srv.VALID_SOURCES
    assert set(ing.INCREMENTAL_SOURCES) <= src_names

    # Seed one GHSA doc without package_entries, then invoke main(["--data-dir", ..., "--backfill-packages"])
    ks = KnowledgeStore(data_dir=tmp_path)
    md = (
        "# GHSA-7R7X-4C4Q-C4QF (CVE-2023-27490): Missing state/PKCE checks\n"
        "Severity: high\n\n### Affected Packages\n- `npm:next-auth` (>=0, fixed:4.20.1)\n"
    )
    ks.upsert_document(
        source="ghsa-advisories",
        category="cve",
        rel_path="advisories/GHSA-7r7x-4c4q-c4qf.json",
        title="GHSA-7R7X-4C4Q-C4QF (CVE-2023-27490): Missing state/PKCE checks",
        url="",
        tags=["ghsa"],
        cves=["CVE-2023-27490"],
        full_text=md,
        sections_with_chunks=[("Summary", "GHSA > npm > next-auth", md, [md])],
    )
    ks.conn.commit()
    ks.close()

    monkeypatch.setattr(sys, "argv", ["secrag-ingest", "--data-dir", str(tmp_path), "--backfill-packages"])
    ing.main()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    res = ro.check_package("next-auth", "4.20.0", "npm")
    assert res["vulnerable_count"] == 1
    ro.close()


def test_read_section_pagination_and_compact_excerpts(tmp_path, monkeypatch):
    """Phase 3 A1: kb_search uses 750-char compact excerpts (tunable via SECRAG_EXCERPT_CHARS)
    and kb_read_section supports offset/max_chars pagination with next_offset and EOF."""
    import secrag.server as srv

    long_body = ("A" * 1200) + "\n" + ("B" * 1200) + "\n" + ("C" * 1200)
    store = KnowledgeStore(data_dir=tmp_path)
    doc_id, _, _ = store.upsert_document(
        source="web-research",
        category="web",
        rel_path="pagination.md",
        title="HTTP Desync Pagination Reference",
        url="",
        tags=["smuggling"],
        cves=[],
        full_text=long_body,
        sections_with_chunks=[("CL.TE Desync", "Research > CL.TE Desync", long_body, [long_body])],
    )
    store.conn.commit()
    sec_row = store.conn.execute("SELECT id FROM sections WHERE doc_id = ?", (doc_id,)).fetchone()
    sec_id = int(sec_row["id"])
    store.close()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    try:
        # Compact default excerpt (750 chars) and SECRAG_EXCERPT_CHARS override.
        monkeypatch.delenv("SECRAG_EXCERPT_CHARS", raising=False)
        retr = HybridRetriever(store=ro, embedder=_DummyEmbedder(), reranker=None)
        retr.reranker.enabled = False
        r_default = retr.search("HTTP Desync Pagination", top_k=3)
        assert len(r_default["results"]) == 1
        assert len(r_default["results"][0]["excerpt"]) < 840
        assert "[truncated; call kb_read_section" in r_default["results"][0]["excerpt"]

        monkeypatch.setenv("SECRAG_EXCERPT_CHARS", "400")
        r_small = retr.search("HTTP Desync Pagination", top_k=3)
        assert len(r_small["results"][0]["excerpt"]) < 490

        # Paginated read_section: page 1 -> page 2 -> EOF.
        p1 = ro.read_section(doc_id, section_id=sec_id, max_chars=1000, offset=0)
        assert p1 is not None
        assert p1["total_chars"] == len(long_body)
        assert p1["offset"] == 0
        assert p1["next_offset"] == 1000
        assert p1["truncated"] is True
        assert p1["eof"] is False
        assert len(p1["content"]) == 1000

        p2 = ro.read_section(doc_id, section_id=sec_id, max_chars=1000, offset=1000)
        assert p2["offset"] == 1000
        assert p2["next_offset"] == 2000
        assert p2["content"] == long_body[1000:2000]

        eof = ro.read_section(doc_id, section_id=sec_id, max_chars=1000, offset=99999)
        assert eof["eof"] is True
        assert eof["content"] == ""
        assert eof["next_offset"] is None

        monkeypatch.setattr(srv, "_store", ro)
        out1 = srv.kb_read_section(doc_id=doc_id, section_id=sec_id, offset=0, max_chars=1000)
        assert "showing chars 0-1000" in out1
        assert f"offset=1000" in out1
        out_eof = srv.kb_read_section(doc_id=doc_id, section_id=sec_id, offset=99999, max_chars=1000)
        assert "past end of content" in out_eof
    finally:
        ro.close()


def test_add_playbook_cli_sanitizes_and_indexes_artex_playbooks(tmp_path, monkeypatch, capsys):
    """Phase 3 A4: --add-playbook rejects unsanitized secrets/IPs fail-closed and
    indexes clean playbooks into source='artex-playbooks' searchable via HybridRetriever."""
    import json
    import sys
    import pytest
    import secrag.ingest as ing
    import secrag.server as srv
    from secrag.retriever import INTENT_SOURCE_BOOSTS, TACTICAL_SOURCES

    assert "artex-playbooks" in srv.VALID_SOURCES
    assert "artex-playbooks" in TACTICAL_SOURCES
    assert INTENT_SOURCE_BOOSTS["bounty"]["artex-playbooks"] >= 0.10

    # 1. Unsanitized IP/secret/IPv6 must fail closed with exit code 2.
    bad_md = tmp_path / "bad.md"
    bad_md.write_text(
        "# Raw Finding\n\nLeaked host 10.20.30.40 with Authorization: Bearer supersecretvalue123456\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        ["secrag-ingest", "--data-dir", str(tmp_path), "--add-playbook", str(bad_md), "--skip-embed"],
    )
    with pytest.raises(SystemExit) as exc:
        ing.main()
    assert exc.value.code == 2

    bad_v6 = tmp_path / "bad_v6.md"
    bad_v6.write_text(
        "# Raw IPv6 Finding\n\nInternal SSRF pivot directly reached 2001:db8::42 over link-local metadata endpoint.\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        ["secrag-ingest", "--data-dir", str(tmp_path), "--add-playbook", str(bad_v6), "--skip-embed"],
    )
    with pytest.raises(SystemExit) as exc_v6:
        ing.main()
    assert exc_v6.value.code == 2

    # 2. Clean sanitized playbook (including HH:MM:SS timestamps and C++/CSS :: tokens) must index cleanly.
    good_md = tmp_path / "good.md"
    good_md.write_text(
        "# OAuth OpenID return_to Suffix Validation Bypass\n\n"
        "## Vulnerability Pattern\n"
        "- Class: open-redirect-ato\n\n"
        "## Verification Methodology\n"
        "Observed at 12:34:56 during token check (note CSS ::cafe pseudo selector is benign). "
        "Test suffix validation on https://<target-host>/oauth/callback using lookalike suffix domains "
        "and confirm token redirection without sending credentials.\n",
        encoding="utf-8",
    )
    capsys.readouterr()
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "secrag-ingest",
            "--data-dir",
            str(tmp_path),
            "--add-playbook",
            str(good_md),
            "--playbook-title",
            "OAuth OpenID return_to Suffix Bypass",
            "--playbook-category",
            "writeups",
            "--playbook-rel-path",
            "finding-77.md",
            "--playbook-tags",
            "oauth,openid,ato",
            "--skip-embed",
        ],
    )
    ing.main()
    out = capsys.readouterr().out.strip()
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["doc_id"] > 0
    assert payload["chunks"] >= 1

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    try:
        st = ro.stats()
        src_names = {s["source"] for s in st["sources"]}
        assert "artex-playbooks" in src_names
        retr = HybridRetriever(store=ro, embedder=_DummyEmbedder(), reranker=None)
        retr.reranker.enabled = False
        res = retr.search("OAuth OpenID return_to suffix validation bypass", focus="bounty", top_k=3)
        assert len(res["results"]) >= 1
        assert res["results"][0]["source"] == "artex-playbooks"
    finally:
        ro.close()


def test_versions_sp_ordering_and_like_wildcard_escape(tmp_path):
    """Round 1 regressions: Service Pack qualifiers sort after final release, and
    check_package LIKE fallback escapes '_' wildcards."""
    from secrag.versions import compare_versions

    assert compare_versions("1.2.3-sp1", "1.2.3") == 1
    assert compare_versions("1.2.3-sp2", "1.2.3-sp1") == 1

    ks = KnowledgeStore(data_dir=tmp_path)
    ks.upsert_document(
        source="ghsa-advisories",
        category="cve",
        rel_path="advisories/GHSA-aaaa-bbbb-cccc.json",
        title="GHSA-AAAA-BBBB-CCCC: Scoped pkg test",
        url="",
        tags=["ghsa"],
        cves=[],
        full_text="Scoped pkg test",
        sections_with_chunks=[("Summary", "GHSA > npm > @org/next-auth", "Scoped pkg test", ["Scoped pkg test"])],
        package_entries=[
            ("GHSA-AAAA-BBBB-CCCC", "", "npm", "@org/next-auth", "0", "2.0.0", "", "high", "Scoped pkg test"),
        ],
    )
    ks.conn.commit()
    ks.close()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    try:
        # '_' must NOT match '-' in '@org/next-auth'.
        assert ro.check_package("next_auth", "1.0.0", "npm")["vulnerable_count"] == 0
        # Exact suffix 'next-auth' still matches '@org/next-auth'.
        assert ro.check_package("next-auth", "1.0.0", "npm")["vulnerable_count"] == 1
    finally:
        ro.close()


def test_kb_read_section_conditional_outline_and_caps(tmp_path, monkeypatch):
    """Phase 1 bugfix: outline is emitted only on section_id=0 or section_not_found,
    and max_chars caps keep formatted responses strictly below 8000 chars."""
    import secrag.server as srv

    body_a = "X" * 10000
    body_b = "Y" * 300
    store = KnowledgeStore(data_dir=tmp_path)
    doc_id, _, _ = store.upsert_document(
        source="hacktricks",
        category="web",
        rel_path="multi.md",
        title="Multi-Section Reference",
        url="",
        tags=["web"],
        cves=[],
        full_text=body_a + "\n" + body_b,
        sections_with_chunks=[
            ("Section A", "Doc > Section A", body_a, [body_a[:1200]]),
            ("Section B", "Doc > Section B", body_b, [body_b]),
        ],
    )
    store.conn.commit()
    sec_rows = store.conn.execute("SELECT id FROM sections WHERE doc_id = ? ORDER BY section_idx ASC", (doc_id,)).fetchall()
    sec_a = int(sec_rows[0]["id"])
    store.close()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    try:
        monkeypatch.setattr(srv, "_store", ro)
        direct = srv.kb_read_section(doc_id=doc_id, section_id=sec_a, offset=0, max_chars=12000)
        assert "## Document Sections Outline" not in direct
        assert len(direct) < 8000

        overview = srv.kb_read_section(doc_id=doc_id, section_id=0)
        assert "## Document Sections Outline" in overview
        assert len(overview) < 8000

        missing = srv.kb_read_section(doc_id=doc_id, section_id=999999)
        assert "## Document Sections Outline" in missing
        assert "was not found in `doc_id=" in missing
    finally:
        ro.close()


def test_kb_lookup_cve_compact_cap_and_source_tag(tmp_path, monkeypatch):
    """Phase 1 bugfix: kb_lookup_cve emits source tag for KBTelemetry and stays under 8000 chars."""
    import secrag.server as srv

    store = KnowledgeStore(data_dir=tmp_path)
    for i in range(10):
        long_text = f"CVE-2025-99999 advisory detail #{i} " + ("Z" * 1500)
        store.upsert_document(
            source="cisa-kev" if i == 0 else "ghsa-advisories",
            category="cve",
            rel_path=f"cve-{i}.md",
            title=f"CVE-2025-99999 record {i}",
            url="",
            tags=["cve"],
            cves=["CVE-2025-99999"],
            full_text=long_text,
            sections_with_chunks=[("Details", f"CVE > {i}", long_text, [long_text[:1000]])],
            cve_entries=[("CVE-2025-99999", "high", i == 0, "summary")],
        )
    store.conn.commit()
    store.close()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    try:
        monkeypatch.setattr(srv, "_store", ro)
        out = srv.kb_lookup_cve("CVE-2025-99999")
        assert "| source: `cisa-kev`" in out
        assert "(6 record(s))" in out
        assert len(out) < 8000
    finally:
        ro.close()


def test_search_rejects_punctuation_only_and_low_rerank_noise(tmp_path):
    """Phase 1 bugfix: punctuation-only queries return empty without vector fallback,
    and pure-vector low-confidence noise below raw sigmoid 0.10 is filtered even on boosted sources."""
    class _LowReranker:
        enabled = True
        _failed = False

        def score(self, query, passages):
            # sigmoid(-5.0) ~= 0.0067 < 0.10
            return [-5.0 for _ in passages]

    store = KnowledgeStore(data_dir=tmp_path)
    store.upsert_document(
        source="artex-playbooks",
        category="web",
        rel_path="ssrf.md",
        title="SSRF Guide",
        url="",
        tags=["ssrf"],
        cves=[],
        full_text="SSRF metadata probe guide",
        sections_with_chunks=[("SSRF", "Web > SSRF", "SSRF metadata probe guide", ["SSRF metadata probe guide"])],
    )
    store.upsert_document(
        source="portswigger-labs",
        category="web",
        rel_path="xss.md",
        title="XSS Guide",
        url="",
        tags=["xss"],
        cves=[],
        full_text="Cross-site scripting defense guide",
        sections_with_chunks=[("XSS", "Web > XSS", "Cross-site scripting defense guide", ["Cross-site scripting defense guide"])],
    )
    store.conn.commit()
    emb = _DummyEmbedder()
    vec_idx = store.open_writable_vector_index()
    for batch in store.iter_unembedded_chunks(batch_size=32):
        ids = [cid for cid, _ in batch]
        vecs = emb.embed_documents([t for _, t in batch])
        vec_idx.add(np.asarray(ids, dtype=np.uint64), vecs.astype(np.float16))
        store.mark_chunks_embedded(ids)
    store.save_vector_index_atomic(vec_idx)
    store.close()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    try:
        retr = HybridRetriever(store=ro, embedder=emb, reranker=_LowReranker())
        empty_punct = retr.search("!!! ??? --- ...")
        assert empty_punct["mode"] == "empty"
        assert empty_punct["results"] == []

        # Even with focus="bounty" (+0.11 artex-playbooks boost), raw sigmoid 0.0067 < 0.10 is filtered.
        noise = retr.search("zzzzzznonexistenttokenqqq", focus="bounty")
        assert noise["results"] == []
    finally:
        ro.close()


def test_version_in_range_and_split_open_ended_zero():
    """Phase 1 bugfix: explicit unfixed >=0 / >=0.0.0 ranges evaluate as vulnerable,
    while completely empty ranges remain indeterminate (None)."""
    from secrag.versions import _split_ver_tokens_to_intervals, version_in_range

    assert version_in_range("1.2.3", "0", "", "") is True
    assert version_in_range("1.2.3", "0.0.0", "", "") is True
    assert version_in_range("1.2.3", "*", "", "") is True
    assert version_in_range("1.2.3", "", "", "") is None
    assert _split_ver_tokens_to_intervals(">=0") == [("0", "", "")]
    assert _split_ver_tokens_to_intervals(">=0.0.0") == [("0.0.0", "", "")]
    assert _split_ver_tokens_to_intervals(">=0, fixed:1.2.0, >=2.0.0") == [
        ("0", "1.2.0", ""),
        ("2.0.0", "", ""),
    ]


def test_mcp_tool_docstrings_expose_top_sources_and_routing():
    """Phase 2: kb_search surfaces top tactical sources directly without kb_stats,
    and kb_lookup_cve guides library@version callers toward kb_check_package."""
    import secrag.server as srv

    search_doc = srv.kb_search.__doc__ or ""
    for required in ("artex-playbooks", "hackerone-disclosed", "portswigger-labs"):
        assert required in search_doc
    assert "see kb_stats" not in search_doc
    assert "kb_check_package" in (srv.kb_lookup_cve.__doc__ or "")
    assert "500-6800, default 4000" in (srv.kb_read_section.__doc__ or "")


def test_split_section_rebalances_oversized_code_fences_and_long_lines():
    """Phase 3A: oversized fenced code blocks close/reopen fences across chunks and long lines wrap."""
    from secrag.chunker import MAX_CHUNK_CHARS, _parse_fence_line, _split_section_to_chunks

    code_lines = [f"payload_step_{i} = 'value_{i}_" + ("x" * 70) + "'" for i in range(45)]
    fenced_md = "```python\n" + "\n".join(code_lines) + "\n```"
    chunks = _split_section_to_chunks(fenced_md)
    assert len(chunks) >= 2
    for ch in chunks:
        assert len(ch) <= MAX_CHUNK_CHARS
        assert ch.startswith("```python\n")
        assert ch.endswith("\n```")
        fence_count = sum(1 for ln in ch.splitlines() if _parse_fence_line(ln) is not None)
        assert fence_count == 2
        assert ch.strip() != "```"

    long_line = "A" * 5000
    line_chunks = _split_section_to_chunks(long_line)
    assert len(line_chunks) == 3
    assert all(len(c) <= MAX_CHUNK_CHARS for c in line_chunks)
    assert "".join(line_chunks) == long_line


def test_chunk_markdown_strips_boilerplate_heading_only_and_aligns_section_cap():
    """Phase 3A: boilerplate, empty heading stubs, and out-of-section chunks are prevented."""
    from secrag.chunker import MAX_SECTION_CHARS

    md = (
        "# Empty Heading\n\n"
        "## Real Section\n"
        "{{#include ../banners/hacktricks-training.md}}\n"
        "*No vulnerability information available.*\n"
        "Actual exploit mechanics and verification details.\n"
        + ("B" * (MAX_SECTION_CHARS + 2000))
    )
    secs = chunk_markdown(md, doc_title="Doc", root_breadcrumb="Doc", min_body_chars=20)
    assert len(secs) == 1
    heading, _, sec_content, chunks = secs[0]
    assert heading == "Real Section"
    assert "hacktricks-training" not in sec_content
    assert "No vulnerability information available" not in sec_content
    assert len(sec_content) <= MAX_SECTION_CHARS
    assert chunks and all("B" * 100 in c or "Actual exploit" in c for c in chunks)
    # Chunk total must never exceed MAX_SECTION_CHARS content.
    assert sum(len(c) for c in chunks) <= MAX_SECTION_CHARS + 400


def test_language_and_link_farm_filters():
    """Phase 3A: non-English translations and pure link lists are flagged while English + code pass."""
    from secrag.chunker import is_link_farm, is_non_english_text

    zh_doc = "# 提示注入\n\n" + ("这是一个用于测试大型语言模型安全性的中文翻译文档内容。" * 5)
    en_unicode_doc = "# Bypass Techniques -> Unicode\n\nTest normalization forms and arrow glyphs in payloads like café and naïve inputs across proxies."
    assert is_non_english_text(zh_doc) is True
    assert is_non_english_text(en_unicode_doc) is False

    farm = "# Awesome Links\n" + "\n".join(f"- [Report {i}](https://example.com/r/{i})" for i in range(6))
    writeup_with_code = (
        "# Real SSRF Writeup\n\nExploit details:\n```http\nGET /proxy?url=http://169.254.169.254 HTTP/1.1\n```\n"
        + "\n".join(f"- [Ref {i}](https://example.com/{i})" for i in range(4))
    )
    assert is_link_farm(farm) is True
    assert is_link_farm(writeup_with_code) is False


def test_hackerone_and_trickest_signal_hygiene():
    """Phase 3A: low/none H1 reports without bounty stay lexical-only, and feed-only Trickest CVEs drop."""
    from secrag.chunker import parse_hackerone_report_md, parse_trickest_cve_md

    low_long = (
        "# Logout CSRF or minor note\n"
        "| Field | Value |\n|---|---|\n"
        "| **Report ID** | 18503 |\n| **Program** | Example |\n| **Severity** | Low |\n| **Bounty** | $0 |\n\n"
        + ("Minor non-actionable behavior description in legacy UI. " * 30)
    )
    high_report = (
        "# Account Takeover via OAuth\n"
        "| Field | Value |\n|---|---|\n"
        "| **Report ID** | 991234 |\n| **Program** | Example |\n| **Severity** | High |\n| **Bounty** | $2,500 |\n\n"
        + ("Missing state and redirect_uri prefix validation allows token theft. " * 20)
    )
    p_low = parse_hackerone_report_md(low_long, "18503.md")
    p_high = parse_hackerone_report_md(high_report, "991234.md")
    assert p_low is not None and p_low["is_high_signal"] is False
    assert p_high is not None and p_high["is_high_signal"] is True

    feed_only = (
        "# CVE-2026-1111\n### Description\nExample vulnerability description text with enough characters to exceed eighty.\n"
        "#### Github\n- https://github.com/fkie-cad/nvd-json-data-feeds\n- https://github.com/w4zu/Debian_security\n"
    )
    real_poc = (
        "# CVE-2026-2222\n### Description\nExample vulnerability description text with enough characters to exceed eighty.\n"
        "#### Github\n- https://github.com/fkie-cad/nvd-json-data-feeds\n- https://github.com/researcher/cve-2026-2222-poc\n"
    )
    assert parse_trickest_cve_md(feed_only, "2026/CVE-2026-1111.md") is None
    parsed_poc = parse_trickest_cve_md(real_poc, "2026/CVE-2026-2222.md")
    assert parsed_poc is not None and "cve-2026-2222-poc" in parsed_poc["full_text"]


def test_clip_rerank_passage_preserves_header_and_skips_url_list():
    """Phase 3A: reranker clipping keeps breadcrumb + payload while stripping short URL bullet noise."""
    from secrag.embeddings import _clip_rerank_passage

    passage = (
        "HackTricks > Web > SSRF\n"
        + "\n".join(f"- https://ref.example.com/link/{i}" for i in range(25))
        + "\nPayload: http://169.254.169.254/latest/meta-data/"
    )
    clipped = _clip_rerank_passage(passage, 300)
    assert clipped.startswith("HackTricks > Web > SSRF\n")
    assert "Payload: http://169.254.169.254/latest/meta-data/" in clipped
    assert len(clipped) <= 300


def test_prune_missing_source_docs_queues_deleted_vectors_and_guards_empty(tmp_path):
    """Phase 3A: prune_missing_source_docs drops stale docs, queues deleted_vectors, and ignores empty keep sets."""
    store = KnowledgeStore(data_dir=tmp_path)
    _, ids_keep, _ = store.upsert_document(
        source="web-research",
        category="web",
        rel_path="keep.md",
        title="Keep",
        url="",
        tags=["web"],
        cves=[],
        full_text="Keep body text",
        sections_with_chunks=[("Keep", "Keep", "Keep body text", ["Keep body text"])],
    )
    _, ids_drop, _ = store.upsert_document(
        source="web-research",
        category="web",
        rel_path="drop.md",
        title="Drop",
        url="",
        tags=["web"],
        cves=[],
        full_text="Drop body text",
        sections_with_chunks=[("Drop", "Drop", "Drop body text", ["Drop body text"])],
    )
    store.mark_chunks_embedded([*ids_keep, *ids_drop])
    store.conn.commit()

    # Empty keep set must be a safe no-op.
    assert store.prune_missing_source_docs("web-research", set()) == 0
    assert store.conn.execute("SELECT COUNT(*) FROM documents WHERE source = 'web-research'").fetchone()[0] == 2

    pruned = store.prune_missing_source_docs("web-research", {"keep.md"})
    assert pruned == 1
    remaining = store.conn.execute("SELECT rel_path FROM documents WHERE source = 'web-research'").fetchall()
    assert [r["rel_path"] for r in remaining] == ["keep.md"]
    assert set(store.get_deleted_vector_ids()) == set(ids_drop)
    store.close()


def test_versioned_hash_triggers_reparse_and_skips_translation_dirs(tmp_path):
    """Phase 3A: versioned_hash differs from legacy raw sha256 and _iter_files skips translation dirs."""
    import secrag.ingest as ing
    from secrag.storage import sha256_text

    raw = "# Security Guide\nBody content"
    assert ing.versioned_hash(raw) != sha256_text(raw)

    (tmp_path / "en").mkdir()
    (tmp_path / "translations" / "zh-cn").mkdir(parents=True)
    en_file = tmp_path / "en" / "guide.md"
    tr_file = tmp_path / "translations" / "zh-cn" / "guide.md"
    en_file.write_text("English guide body " * 5, encoding="utf-8")
    tr_file.write_text("Translated guide body " * 5, encoding="utf-8")

    found = [p for p in ing._iter_files(tmp_path, {".md"})]
    assert en_file in found
    assert tr_file not in found


def test_epss_upsert_and_inline_lookup_and_check_package(tmp_path, monkeypatch):
    import secrag.server as srv

    store = KnowledgeStore(tmp_path)
    try:
        store.upsert_document(
            source="cvelist-v5",
            category="cve",
            rel_path="2024/CVE-2024-9001.json",
            title="CVE-2024-9001: RCE in demo-pkg",
            url="https://cve.org/CVERecord?id=CVE-2024-9001",
            tags=["cve"],
            cves=["CVE-2024-9001"],
            full_text="CVE-2024-9001 affects demo-pkg < 2.0.0",
            sections_with_chunks=[("Summary", "CVE-2024-9001", "Affects demo-pkg before 2.0.0", ["Affects demo-pkg before 2.0.0"])],
            cve_entries=[("CVE-2024-9001", "high", False, "RCE in demo-pkg")],
            package_entries=[("CVE-2024-9001", "CVE-2024-9001", "pypi", "demo-pkg", "1.0.0", "2.0.0", "", "high", "Older high vuln")],
        )
        store.upsert_document(
            source="ghsa-advisories",
            category="cve",
            rel_path="2024/GHSA-1111-2222-3333.json",
            title="GHSA-1111-2222-3333 (CVE-2024-9002): SQLi in demo-pkg",
            url="https://github.com/advisories/GHSA-1111-2222-3333",
            tags=["ghsa"],
            cves=["CVE-2024-9002"],
            full_text="GHSA-1111-2222-3333 affects demo-pkg < 2.0.0",
            sections_with_chunks=[("Summary", "GHSA-1111-2222-3333", "Affects demo-pkg before 2.0.0", ["Affects demo-pkg before 2.0.0"])],
            cve_entries=[("CVE-2024-9002", "high", False, "SQLi in demo-pkg")],
            package_entries=[("GHSA-1111-2222-3333", "CVE-2024-9002", "pypi", "demo-pkg", "1.0.0", "2.0.0", "", "high", "Higher EPSS vuln")],
        )
        inserted = store.upsert_epss_rows(
            [
                ("CVE-2024-9001", 0.012, 0.420, "v2026.06.15", "2026-12-01"),
                ("CVE-2024-9002", 0.785, 0.991, "v2026.06.15", "2026-12-01"),
            ]
        )
        assert inserted == 2
        store.conn.commit()

        monkeypatch.setattr(srv, "_get_store", lambda: store)
        cve_out = srv.kb_lookup_cve("CVE-2024-9002")
        assert "EPSS: **78.5% (99.1th pct, 2026-12-01)**" in cve_out
        assert len(cve_out) < 8000

        pkg_out = srv.kb_check_package("demo-pkg", "1.5.0", "pypi")
        assert "EPSS: 78.5% (p99)" in pkg_out
        assert pkg_out.index("CVE-2024-9002") < pkg_out.index("CVE-2024-9001")
        assert len(pkg_out) < 8000

        # Simulate legacy DB lacking cve_epss table -> must degrade cleanly without errors.
        store.conn.execute("DROP TABLE cve_epss")
        store.conn.commit()
        store._has_epss_table_cached = False
        assert store.get_epss("CVE-2024-9002") is None
        legacy_pkg = store.check_package("demo-pkg", "1.5.0", ecosystem="pypi")
        assert legacy_pkg["vulnerable_count"] == 2
    finally:
        store.close()


def test_osv_check_package_dedup_and_native_id_lookup(tmp_path, monkeypatch):
    import io
    import json
    import zipfile
    import secrag.ingest as ing

    store = KnowledgeStore(tmp_path)
    try:
        # Build synthetic PyPI/all.zip containing MAL-* (skip), GHSA-* (skip), and PYSEC-* (keep)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("MAL-2026-0001.json", json.dumps({"id": "MAL-2026-0001", "summary": "Typosquat malware"}))
            zf.writestr("GHSA-aaaa-bbbb-cccc.json", json.dumps({"id": "GHSA-aaaa-bbbb-cccc", "summary": "Mirrored GHSA"}))
            zf.writestr(
                "PYSEC-2024-435.json",
                json.dumps(
                    {
                        "id": "PYSEC-2024-435",
                        "aliases": ["CVE-2024-5555"],
                        "summary": "Deserialization bug in foo-lib",
                        "details": "Detailed exploitation note for PYSEC-2024-435 affecting foo-lib before 1.2.0.",
                        "database_specific": {"severity": "CRITICAL"},
                        "affected": [
                            {
                                "package": {"ecosystem": "PyPI", "name": "foo-lib"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
                            }
                        ],
                    }
                ),
            )
        zip_bytes = buf.getvalue()

        class _Resp:
            def __init__(self, content: bytes):
                self.content = content
            def raise_for_status(self):
                return None

        class _Client:
            def __init__(self, *a, **kw):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def get(self, url, **kw):
                if "/PyPI/all.zip" in url:
                    return _Resp(zip_bytes)
                empty = io.BytesIO()
                with zipfile.ZipFile(empty, "w"):
                    pass
                return _Resp(empty.getvalue())

        monkeypatch.setattr(ing.httpx, "Client", _Client)
        ing.ingest_osv_advisories(store, tmp_path / "_src")

        # Direct native OSV ID lookup works for PYSEC-*
        lk = store.lookup_cve("PYSEC-2024-435")
        assert lk["cve_id"] == "PYSEC-2024-435"
        assert lk["match_count"] == 1
        assert "CVE-2024-5555" in lk["linked_cves"]

        # Add duplicate GHSA and cvelist-v5 advisories for the same CVE + package -> check_package must dedup to GHSA
        store.upsert_document(
            source="cvelist-v5",
            category="cve",
            rel_path="cve/CVE-2024-5555.json",
            title="CVE-2024-5555",
            url="",
            tags=["cve"],
            cves=["CVE-2024-5555"],
            full_text="CVE-2024-5555 foo-lib",
            sections_with_chunks=[("Summary", "CVE-2024-5555", "CVE-2024-5555 foo-lib", ["CVE-2024-5555 foo-lib"])],
            cve_entries=[("CVE-2024-5555", "critical", False, "foo-lib cve")],
            package_entries=[("CVE-2024-5555", "CVE-2024-5555", "pypi", "foo-lib", "0", "1.2.0", "", "critical", "cvelist entry")],
        )
        store.upsert_document(
            source="ghsa-advisories",
            category="cve",
            rel_path="ghsa/GHSA-zzzz-1111-2222.json",
            title="GHSA-zzzz-1111-2222 (CVE-2024-5555)",
            url="",
            tags=["ghsa"],
            cves=["CVE-2024-5555"],
            full_text="GHSA foo-lib",
            sections_with_chunks=[("Summary", "GHSA-zzzz-1111-2222", "GHSA foo-lib", ["GHSA foo-lib"])],
            cve_entries=[("CVE-2024-5555", "critical", False, "foo-lib ghsa")],
            package_entries=[("GHSA-zzzz-1111-2222", "CVE-2024-5555", "pypi", "foo-lib", "0", "1.2.0", "", "critical", "ghsa entry")],
        )
        store.conn.commit()

        pkg = store.check_package("foo-lib", "1.0.0", ecosystem="pypi")
        assert pkg["vulnerable_count"] == 1
        assert pkg["vulnerable"][0]["source"] == "ghsa-advisories"
        assert pkg["vulnerable"][0]["advisory_id"] == "GHSA-ZZZZ-1111-2222"
    finally:
        store.close()


def test_html_to_markdown_and_rfc_xml_parser():
    import secrag.ingest as ing

    sample_html = """
    <html><head><title>PDO SQLi</title></head><body>
      <nav>Marketing nav links should disappear</nav>
      <h1>Novel SQL Injection in PDO</h1>
      <p>Prepared statements with <code>PDO::ATTR_EMULATE_PREPARES</code> allow injection.</p>
      <pre><code>$stmt = $pdo-&gt;prepare($sql);</code></pre>
      <footer>Privacy Policy Terms</footer>
    </body></html>
    """
    title, md = ing.html_to_markdown(sample_html)
    assert title == "Novel SQL Injection in PDO"
    assert "Marketing nav links" not in md
    assert "Privacy Policy" not in md
    assert "`PDO::ATTR_EMULATE_PREPARES`" in md
    assert "```" in md and md.count("```") % 2 == 0

    sample_rfc_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <rfc number="9700">
      <front><title>Best Current Practice for OAuth 2.0 Security</title></front>
      <middle>
        <section pn="section-4.1">
          <name>Redirect URI Validation</name>
          <t>Clients MUST use exact string matching on redirect URIs to stop open redirector chains.</t>
          <sourcecode>GET /authorize?redirect_uri=https://client.example/cb HTTP/1.1</sourcecode>
        </section>
      </middle>
    </rfc>"""
    r_title, r_md = ing.parse_rfc_xml_to_markdown(sample_rfc_xml, "9700")
    assert "RFC 9700: Best Current Practice for OAuth 2.0 Security" in r_title
    assert "## 4.1 Redirect URI Validation" in r_md
    assert "exact string matching" in r_md


def test_portswigger_research_is_opt_in_only():
    import secrag.ingest as ing
    import secrag.server as srv

    by_name = {name: (phase, fn) for name, phase, fn in ing.SOURCES}
    assert "portswigger-research" in by_name
    assert by_name["portswigger-research"][0] == 5
    assert "portswigger-research" not in ing.INCREMENTAL_SOURCES
    assert "portswigger-research" in srv.VALID_SOURCES
    # --all selects phase in (1, 2, 3), keeping phase 5 opt-in via --source portswigger-research
    all_selected = [name for name, phase, _ in ing.SOURCES if phase in (1, 2, 3)]
    assert "portswigger-research" not in all_selected
    for expected in ("epss", "assetnote-research", "oauth-auth", "api-security", "osv-advisories"):
        assert expected in by_name


def test_playbooks_delete_list_batch_and_opsec_hardening(tmp_path):
    import json
    import subprocess
    import sys
    from secrag.playbooks import PlaybookValidationError, delete_playbook, ingest_playbook_file, list_playbooks, validate_sanitized_playbook

    # New OpSec checks: inline curl -H auth header and JSON/YAML secret KV pairs
    with pytest.raises(PlaybookValidationError, match="inline_auth_header"):
        validate_sanitized_playbook(
            "# IDOR Check\n\n```bash\ncurl -H 'Cookie: session_id=supersecret987654' https://example/api\n```"
        )
    with pytest.raises(PlaybookValidationError, match="kv_secret"):
        validate_sanitized_playbook(
            '# OAuth Token Leak\n\nConfig leaked `"client_secret": "super_secret_value_123"` inside JS bundle.'
        )

    store = KnowledgeStore(tmp_path)
    try:
        # Unrelated pending chunk in another source to ensure doc_ids scoping skips it
        store.upsert_document(
            source="web-research",
            category="web",
            rel_path="other.md",
            title="Unrelated doc",
            url="",
            tags=["web"],
            cves=[],
            full_text="Unrelated body " * 6,
            sections_with_chunks=[("Body", "Other", "Unrelated body " * 6, ["Unrelated body " * 6])],
            embed_chunks=True,
        )

        pb1 = tmp_path / "pb1.md"
        pb1.write_text("# BOLA on User Export\n\nSwap numeric object IDs after authentication.", encoding="utf-8")
        res1 = ingest_playbook_file(store, pb1, title="BOLA on User Export", category="api", rel_path="finding-1.md")
        assert res1["chunks"] >= 1

        scoped = list(store.iter_unembedded_chunks(doc_ids=[res1["doc_id"]]))
        flat_ids = {cid for batch in scoped for cid, _ in batch}
        other_cids = {int(r[0]) for r in store.conn.execute("SELECT id FROM chunks WHERE source = 'web-research'").fetchall()}
        assert flat_ids and flat_ids.isdisjoint(other_cids)

        listed = list_playbooks(store)
        assert len(listed) == 1 and listed[0]["rel_path"] == "finding-1.md"

        # Mark chunk embedded=1 so delete_playbook queues it in deleted_vectors
        store.mark_chunks_embedded(list(flat_ids))
        dres = delete_playbook(store, "finding-1.md")
        assert dres["deleted"] is True and dres["removed_vectors"] == len(flat_ids)
        assert list_playbooks(store) == []
        assert set(store.get_deleted_vector_ids()) == flat_ids
    finally:
        store.close()

    # Batch CLI smoke test with --skip-embed (verifies JSON protocol and per-item error isolation)
    good_md = tmp_path / "good.md"
    bad_md = tmp_path / "bad.md"
    good_md.write_text("# Safe SSRF Pattern\n\nCheck internal metadata parser behavior without hostnames.", encoding="utf-8")
    bad_md.write_text("# Bad Leak\n\nOperator forgot user@victim.internal in report body text.", encoding="utf-8")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            [
                {"path": str(good_md), "title": "Safe SSRF Pattern", "category": "web", "rel_path": "finding-10.md", "tags": ["ssrf"]},
                {"path": str(bad_md), "title": "Bad Leak", "category": "web", "rel_path": "finding-11.md", "tags": ["ssrf"]},
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, "-m", "secrag.ingest", "--data-dir", str(tmp_path), "--skip-embed", "--add-playbooks-batch", str(manifest)],
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert len(payload["results"]) == 2
    assert payload["results"][0]["ok"] is True and payload["results"][0]["rel_path"] == "finding-10.md"
    assert payload["results"][1]["ok"] is False and "email" in payload["results"][1]["error"]


def test_round1_regressions_lookup_osv_versions_playbooks_ingest_retriever(tmp_path):
    from unittest.mock import patch
    from secrag.chunker import parse_osv_json
    from secrag.embeddings import LocalEmbedder, LocalReranker
    from secrag.ingest import _ingest_sitemap_research, ingest_osv_advisories, parse_rfc_xml_to_markdown
    from secrag.playbooks import PlaybookValidationError, ingest_playbook_file, validate_sanitized_playbook
    from secrag.retriever import HybridRetriever
    from secrag.versions import parse_version

    # 1. GIT OSV ranges & commit SHAs must not cause false vulnerable matches; open >=0 ecosystems preserved
    assert parse_version("47a1b2c3d4e5f6789012345678901234567890ab") is None
    assert parse_version("a" * 64) is None
    osv_with_git = {
        "id": "PYSEC-2024-1234",
        "aliases": ["CVE-2024-1234"],
        "summary": "Mixed GIT and ECOSYSTEM ranges",
        "details": "Detailed advisory explaining patched version 2.3.4 and open range.",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "demolib"},
                "ranges": [
                    {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "47a1b2c3d4e5f6789012345678901234567890ab"}]},
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.3.4"}]},
                ],
            },
            {
                "package": {"ecosystem": "PyPI", "name": "unfixedlib"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
            },
            {
                "package": {"ecosystem": "PyPI", "name": "emptylib"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": ""}]}],
            },
        ],
    }
    parsed_osv = parse_osv_json(osv_with_git, "PyPI/PYSEC-2024-1234.json")
    assert parsed_osv is not None
    assert "(>=)" not in parsed_osv["full_text"]
    entries = parsed_osv["package_entries"]
    assert all("47a1b2c3" not in e[5] for e in entries)
    assert ("PYSEC-2024-1234", "CVE-2024-1234", "pypi", "unfixedlib", "0", "", "", "", "Mixed GIT and ECOSYSTEM ranges") in entries

    store = KnowledgeStore(tmp_path)
    try:
        # 2. lookup_cve must NOT hijack GO-/RUSTSEC-/PYSEC-4-digit IDs into CVE-*
        for adv_id in ("GO-2020-0001", "RUSTSEC-2023-0045", "PYSEC-2024-1234"):
            cve_num = adv_id.split("-", 1)[1]
            store.upsert_document(
                source="osv-advisories",
                category="cve",
                rel_path=f"{adv_id}.json",
                title=f"{adv_id}: Native advisory record",
                url="",
                tags=["osv"],
                cves=[],
                full_text=f"{adv_id} real native advisory body " * 5,
                sections_with_chunks=[("Summary", adv_id, f"{adv_id} native body " * 4, [f"{adv_id} native body " * 4])],
                cve_entries=[(adv_id, "low", False, f"{adv_id} native")],
                embed_chunks=False,
            )
            store.upsert_document(
                source="cvelist-v5",
                category="cve",
                rel_path=f"CVE-{cve_num}.json",
                title=f"CVE-{cve_num}: Unrelated CVE",
                url="",
                tags=["cve"],
                cves=[f"CVE-{cve_num}"],
                full_text=f"CVE-{cve_num} unrelated body " * 5,
                sections_with_chunks=[("Summary", f"CVE-{cve_num}", f"CVE-{cve_num} unrelated " * 4, [f"CVE-{cve_num} unrelated " * 4])],
                cve_entries=[(f"CVE-{cve_num}", "high", False, f"CVE-{cve_num} unrelated")],
                embed_chunks=False,
            )
            res = store.lookup_cve(adv_id)
            assert res["cve_id"] == adv_id
            assert any(adv_id in m["title"] for m in res["matches"])

        # 3. lookup_cve must resolve linked_cves (e.g., CISA KEV) BEFORE FTS5 mention fallback
        ghsa = "GHSA-aaaa-bbbb-cccc"
        linked_cve = "CVE-2024-9999"
        store.upsert_document(
            source="ghsa-advisories",
            category="cve",
            rel_path=f"{ghsa}.md",
            title=f"{ghsa}: Widget RCE",
            url="",
            tags=["ghsa"],
            cves=[linked_cve],
            full_text=f"{ghsa} widget rce affecting {linked_cve} " * 4,
            sections_with_chunks=[("Body", ghsa, f"{ghsa} linked to {linked_cve}", [f"{ghsa} linked to {linked_cve}"])],
            cve_entries=[(ghsa, "critical", False, f"{ghsa} widget")],
            embed_chunks=False,
        )
        store.upsert_document(
            source="cisa-kev",
            category="cve",
            rel_path=f"{linked_cve}.json",
            title=f"{linked_cve} KEV",
            url="",
            tags=["kev"],
            cves=[linked_cve],
            full_text=f"Intro\n\n{linked_cve} actively exploited in KEV " * 4,
            sections_with_chunks=[
                ("Intro", "Intro", "Generic overview header without identifier.", ["Generic overview header without identifier."]),
                ("Advisory", linked_cve, f"{linked_cve} KEV subsection entry", [f"{linked_cve} KEV subsection entry"]),
            ],
            cve_entries=[(linked_cve, "critical", True, f"{linked_cve} KEV")],
            embed_chunks=False,
        )
        for i in range(6):
            store.upsert_document(
                source="web-research",
                category="web",
                rel_path=f"mention-{i}.md",
                title=f"Blog post #{i}",
                url="",
                tags=["web"],
                cves=[],
                full_text=f"Blog #{i} casually references {ghsa} in passing " * 3,
                sections_with_chunks=[("Body", f"Blog {i}", f"Ref {ghsa}", [f"Ref {ghsa}"])],
                embed_chunks=False,
            )
        ghsa_res = store.lookup_cve(ghsa, limit=6)
        assert ghsa_res["is_kev"] is True
        kev_match = next(m for m in ghsa_res["matches"] if m["is_kev"])
        assert linked_cve in kev_match["title"] and "KEV subsection entry" in kev_match["excerpt"]

        # 4. check_package cross-bucket OSV/GHSA dedup & multi-package isolation
        store.upsert_document(
            source="ghsa-advisories",
            category="cve",
            rel_path="GHSA-dedup-0001.md",
            title="GHSA-dedup-0001: Bug in demolib and sibling",
            url="",
            tags=["ghsa"],
            cves=["CVE-2024-5555"],
            full_text="Advisory covering demolib < 2.0.0 and sibling < 1.0.0",
            sections_with_chunks=[("Body", "GHSA-dedup-0001", "demolib and sibling advisory", ["demolib and sibling advisory"])],
            cve_entries=[],
            package_entries=[
                ("GHSA-dedup-0001", "CVE-2024-5555", "pypi", "demolib", "0", "2.0.0", "", "high", "demolib bug"),
                ("GHSA-dedup-0001", "CVE-2024-5555", "pypi", "demolib-extra", "0", "", "", "high", "demolib-extra unparsed"),
            ],
            embed_chunks=False,
        )
        store.upsert_document(
            source="osv-advisories",
            category="cve",
            rel_path="PyPI/PYSEC-2024-5555.json",
            title="PYSEC-2024-5555: Bug in demolib",
            url="",
            tags=["osv"],
            cves=["CVE-2024-5555"],
            full_text="Unparsed OSV duplicate for CVE-2024-5555",
            sections_with_chunks=[("Body", "PYSEC-2024-5555", "demolib osv stub", ["demolib osv stub"])],
            cve_entries=[],
            package_entries=[
                ("PYSEC-2024-5555", "CVE-2024-5555", "pypi", "demolib", "", "", "", "high", "unparsed dup"),
                ("PYSEC-2024-5555", "CVE-2024-5555", "pypi", "demolib", "0", "2.0.0", "", "high", "patched dup"),
            ],
            embed_chunks=False,
        )
        chk_vuln = store.check_package("demolib", "1.5.0", ecosystem="pypi")
        assert chk_vuln["vulnerable_count"] == 1 and chk_vuln["unparsed_count"] == 0
        chk_pat = store.check_package("demolib", "2.1.0", ecosystem="pypi")
        assert chk_pat["patched_count"] == 1 and chk_pat["unparsed_count"] == 0

        # 5. Playbooks: metadata-only edits update DB + OpSec rejects indented/quoted auth & secret tags/title
        pb_file = tmp_path / "pb_meta.md"
        pb_file.write_text("# Initial Pattern\n\nDetailed target-free verification instructions without secrets.", encoding="utf-8")
        r1 = ingest_playbook_file(store, pb_file, title="Initial Title", category="web", tags=["ssrf"], rel_path="meta.md")
        r2 = ingest_playbook_file(store, pb_file, title="Updated Title", category="api", tags=["idor"], rel_path="meta.md")
        assert r1["unchanged"] is False and r2["unchanged"] is False
        row_pb = store.conn.execute("SELECT title, category, tags FROM documents WHERE id = ?", (r2["doc_id"],)).fetchone()
        assert row_pb["title"] == "Updated Title" and row_pb["category"] == "api" and "idor" in row_pb["tags"]

        with pytest.raises(PlaybookValidationError):
            validate_sanitized_playbook("# Indented\n\n    Authorization: Basic dXNlcjpwYXNz\nBody padding text.")
        with pytest.raises(PlaybookValidationError):
            validate_sanitized_playbook("# Prefix Bypass\n\n> Cookie: <redacted>; sid=secret123456\nBody padding text.")
        with pytest.raises(PlaybookValidationError):
            validate_sanitized_playbook("# KV Prefix Bypass\n\nLeak password=<redacted>leaked123 in debug output text.")
        with pytest.raises(PlaybookValidationError):
            validate_sanitized_playbook("# KV Comma Bypass\n\nLeak password=<redacted>,part2 in debug output text.")
        with pytest.raises(PlaybookValidationError):
            validate_sanitized_playbook("# KV Backtick Leak\n\nInline snippet `api_key`: `secret123` or password=`hunter2` leaked.")
        validate_sanitized_playbook(
            "# Safe Prose\n\nMissing check on `password`:\nvalidate `password=<redacted>`, `api_key`: `<redacted>`, \"api_key=<redacted>\", (api_key=<redacted>), and password=<redacted>."
        )
        with pytest.raises(PlaybookValidationError):
            ingest_playbook_file(store, pb_file, title="Title AKIAIOSFODNN7EXAMPLE", tags=["user@victim.example"], rel_path="meta2.md")
        with pytest.raises(PlaybookValidationError):
            ingest_playbook_file(store, pb_file, title="Safe Title Only", tags=["AKIAIOSFODNN7EXAMPLE"], rel_path="meta3.md")
    finally:
        store.close()

    # 6. Playbook --skip-embed followed by unchanged --add-playbook embeds pending chunks
    import io
    import json
    import subprocess
    import sys
    import zipfile
    import numpy as np

    pb_embed = tmp_path / "embed_recover.md"
    pb_embed.write_text("# SSRF Recovery Playbook\n\nDetailed verification steps with sufficient markdown length.", encoding="utf-8")
    data_dir = tmp_path / "embed_db"
    subprocess.run(
        [sys.executable, "-m", "secrag.ingest", "--data-dir", str(data_dir), "--skip-embed", "--add-playbook", str(pb_embed), "--playbook-rel-path", "recover.md"],
        check=True,
        capture_output=True,
        text=True,
    )
    st_rec = KnowledgeStore(data_dir)
    try:
        assert st_rec.conn.execute("SELECT COUNT(*) FROM chunks WHERE embedded = 0").fetchone()[0] >= 1
    finally:
        st_rec.close()

    class _RecEmbedder(_DummyEmbedder):
        def _ensure_mps(self):
            return False

    with patch("secrag.ingest.LocalEmbedder", lambda *a, **k: _RecEmbedder()):
        import secrag.ingest as ingest_mod
        with patch.object(sys, "argv", ["secrag-ingest", "--data-dir", str(data_dir), "--add-playbook", str(pb_embed), "--playbook-rel-path", "recover.md"]):
            ingest_mod.main()
    st_rec2 = KnowledgeStore(data_dir)
    try:
        assert st_rec2.conn.execute("SELECT COUNT(*) FROM chunks WHERE embedded = 0").fetchone()[0] == 0
    finally:
        st_rec2.close()

    # 7. RFCXML v3 (<figure>, <dl>) & v2 (<section title=...>) + OSV withdrawn prune + sitemap slugs
    rfc_xml = """<rfc><front><title>OAuth DPoP</title></front><middle>
    <section pn="section-4"><name>Proofs</name>
      <dl><dt>htm</dt><dd>HTTP request method</dd></dl>
      <figure><name>DPoP Example</name><sourcecode>POST /token HTTP/1.1</sourcecode></figure>
    </section>
    <section title="Legacy PKCE Section"><t>Legacy v2 paragraph.</t></section>
    </middle></rfc>"""
    _, rfc_md = parse_rfc_xml_to_markdown(rfc_xml, "9449")
    assert "POST /token HTTP/1.1" in rfc_md and "**htm**: HTTP request method" in rfc_md and "Legacy PKCE Section" in rfc_md

    # Withdrawn OSV prune test
    def _make_zip(entries_dict):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for k, v in entries_dict.items():
                zf.writestr(k, json.dumps(v))
        return buf.getvalue()

    active_rec = {"id": "PYSEC-2024-7777", "summary": "Active bug", "details": "Detailed issue text " * 4, "affected": [{"package": {"ecosystem": "PyPI", "name": "wlib"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}]}
    other_active = {"id": "PYSEC-2024-8888", "summary": "Remaining active bug", "details": "Detailed issue text " * 4, "affected": [{"package": {"ecosystem": "PyPI", "name": "klib"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.2"}]}]}]}
    withdrawn_rec = {**active_rec, "withdrawn": "2024-06-01T00:00:00Z"}

    class _MockResp:
        def __init__(self, content=b"", text="", status_code=200):
            self.content = content
            self.text = text
            self.status_code = status_code
        def raise_for_status(self):
            pass

    osv_dir = tmp_path / "osv_prune"
    st_osv = KnowledgeStore(osv_dir)
    try:
        for step_zip in (
            _make_zip({"PYSEC-2024-7777.json": active_rec, "PYSEC-2024-8888.json": other_active}),
            _make_zip({"PYSEC-2024-7777.json": withdrawn_rec, "PYSEC-2024-8888.json": other_active}),
        ):
            class _OSVClient:
                def __init__(self, *a, **k): pass
                def __enter__(self): return self
                def __exit__(self, *a): pass
                def get(self, url, **k):
                    return _MockResp(content=step_zip if "PyPI" in url else _make_zip({}))
            with patch("httpx.Client", _OSVClient):
                ingest_osv_advisories(st_osv, osv_dir)
        kept_rels = [r[0] for r in st_osv.conn.execute("SELECT rel_path FROM documents WHERE source = 'osv-advisories'").fetchall()]
        assert kept_rels == ["PyPI/PYSEC-2024-8888.json"]
    finally:
        st_osv.close()

    # Sitemap non-slashed /rss /articles skip
    sm_urls_fetched = []
    class _SMClient:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def get(self, url, **k):
            if url.endswith("sitemap.xml"):
                return _MockResp(
                    text="<urlset><loc>https://example.org/research/</loc><loc>https://example.org/research/rss</loc><loc>https://example.org/research/articles</loc><loc>https://example.org/research/author/alice</loc><loc>https://example.org/research/rss-smuggling</loc></urlset>"
                )
            sm_urls_fetched.append(url)
            return _MockResp(text="<html><body><article><p>Valid article body.</p></article></body></html>")

    sm_store = KnowledgeStore(tmp_path / "sm")
    try:
        with patch("httpx.Client", _SMClient):
            _ingest_sitemap_research(
                sm_store,
                source="test-sm",
                sitemap_url="https://example.org/sitemap.xml",
                url_prefix="https://example.org/research/",
                root_label="Test Research",
                tags=["test"],
                delay_sec=0.0,
            )
        assert sm_urls_fetched == ["https://example.org/research/rss-smuggling"]
    finally:
        sm_store.close()

    # 8. Single-candidate pure-vector search still runs cross-encoder and enforces 0.10 noise floor
    st_single = KnowledgeStore(tmp_path / "single_vec")
    try:
        emb = _DummyEmbedder()
        _, cids, _ = st_single.upsert_document(
            source="artex-playbooks",
            category="api",
            rel_path="only.md",
            title="Only Playbook",
            url="",
            tags=["playbook"],
            cves=[],
            full_text="Sole playbook content about IDOR checking on invoice endpoints.",
            sections_with_chunks=[("Body", "Only Playbook", "Sole playbook content about IDOR checking.", ["Sole playbook content about IDOR checking."])],
            embed_chunks=True,
        )
        vecs = emb.embed_documents(["Sole playbook content about IDOR checking."])
        idx = st_single.open_writable_vector_index()
        idx.add(np.array(cids, dtype=np.int64), vecs)
        st_single.save_vector_index_atomic(idx)
        st_single.mark_chunks_embedded(cids)
        st_single.conn.commit()

        class _SingleLowReranker(LocalReranker):
            def __init__(self):
                self.enabled = True
                self._failed = False
            def score(self, query, passages):
                return [-5.0 for _ in passages]

        retr = HybridRetriever(st_single, embedder=emb, reranker=_SingleLowReranker())
        out = retr.search("unrelated gibberish xyzqqq", source="artex-playbooks")
        assert out["results"] == []
    finally:
        st_single.close()

    # 9. FTS5-discovered alias linked_cves must still resolve and outrank FTS5 filler at limit
    st_fts = KnowledgeStore(tmp_path / "fts_linked")
    try:
        adv_fts = "PYSEC-2024-4321"
        cve_fts = "CVE-2024-4321"
        st_fts.upsert_document(
            source="osv-advisories",
            category="cve",
            rel_path="pysec-fts.json",
            title=f"{adv_fts} ({cve_fts}) Alias Advisory",
            url="",
            tags=["osv"],
            cves=[cve_fts],
            full_text=f"{adv_fts} alias body without cve_index for adv_fts",
            sections_with_chunks=[("Summary", adv_fts, f"{adv_fts} details on {cve_fts}", [f"{adv_fts} details on {cve_fts}"])],
            cve_entries=[(cve_fts, "high", False, f"{cve_fts} alias")],
            embed_chunks=False,
        )
        st_fts.upsert_document(
            source="cisa-kev",
            category="cve",
            rel_path="kev-fts.json",
            title=f"{cve_fts} Active Exploitation",
            url="",
            tags=["kev"],
            cves=[cve_fts],
            full_text=f"{cve_fts} CISA KEV entry",
            sections_with_chunks=[("Summary", cve_fts, f"{cve_fts} KEV confirmation", [f"{cve_fts} KEV confirmation"])],
            cve_entries=[(cve_fts, "critical", True, f"{cve_fts} KEV")],
            embed_chunks=False,
        )
        for j in range(3):
            st_fts.upsert_document(
                source="web-research",
                category="web",
                rel_path=f"fts-filler-{j}.md",
                title=f"Notes {j}",
                url="",
                tags=["web"],
                cves=[],
                full_text=f"Casual note mentioning {adv_fts} #" + str(j),
                sections_with_chunks=[("Body", "Notes", f"Mentions {adv_fts}", [f"Mentions {adv_fts}"])],
                embed_chunks=False,
            )
        res_fts = st_fts.lookup_cve(adv_fts, limit=3)
        assert res_fts["is_kev"] is True and any(m["source"] == "cisa-kev" for m in res_fts["matches"])
    finally:
        st_fts.close()


def test_p0_p1_p2_audit_regressions(tmp_path):
    import fcntl
    import json
    import os
    from pathlib import Path
    import subprocess
    import sys
    from secrag.versions import _split_ver_tokens_to_intervals, compare_versions, version_in_range

    # 1. SemVer numeric vs pre-release, OpenSSL, distro, epoch, and GHSA < / > / = intervals.
    assert compare_versions("1.0.0-2", "1.0.0-alpha") == -1
    assert compare_versions("1.0.0-10", "1.0.0-rc1") == -1
    assert compare_versions("1.1.1k", "1.1.1") == 1
    assert compare_versions("1.1.1a", "1.1.1k") == -1
    assert compare_versions("1.2.3-r1", "1.2.3") == 1
    assert compare_versions("1:1.0.0", "2.0.0") == 1
    assert _split_ver_tokens_to_intervals(">=1.0.0, <2.0.0") == [("1.0.0", "2.0.0", "")]
    assert _split_ver_tokens_to_intervals(">1.0.0, <=2.0.0") == [(">1.0.0", "", "2.0.0")]
    assert _split_ver_tokens_to_intervals("=1.5.0") == [("1.5.0", "", "1.5.0")]
    assert version_in_range("2.5.0", "1.0.0", "2.0.0", "") is False
    assert version_in_range("1.0.0", ">1.0.0", "", "2.0.0") is False
    assert version_in_range("1.0.1", ">1.0.0", "", "2.0.0") is True

    # 2. Higher-precedence patched (ghsa-advisories) overrides lower-precedence vulnerable (cvelist-v5).
    store = KnowledgeStore(data_dir=tmp_path / "pkgdb")
    try:
        store.upsert_document(
            source="cvelist-v5",
            category="cve",
            rel_path="cve/CVE-2025-9999.json",
            title="CVE-2025-9999",
            url="",
            tags=["cve"],
            cves=["CVE-2025-9999"],
            full_text="CVE-2025-9999 demo",
            sections_with_chunks=[("Body", "CVE", "CVE-2025-9999 demo", ["CVE-2025-9999 demo"])],
            package_entries=[("CVE-2025-9999", "CVE-2025-9999", "npm", "demo-lib", "1.0.0", "2.0.0", "", "high", "broad")],
            embed_chunks=False,
        )
        store.upsert_document(
            source="ghsa-advisories",
            category="cve",
            rel_path="ghsa/GHSA-1111-2222-3333.md",
            title="GHSA-1111-2222-3333",
            url="",
            tags=["ghsa"],
            cves=["CVE-2025-9999"],
            full_text="GHSA patched at 1.5.0",
            sections_with_chunks=[("Body", "GHSA", "GHSA patched at 1.5.0", ["GHSA patched at 1.5.0"])],
            package_entries=[("GHSA-1111-2222-3333", "CVE-2025-9999", "npm", "demo-lib", "1.0.0", "1.5.0", "", "high", "exact")],
            embed_chunks=False,
        )
        store.conn.commit()
        res_pkg = store.check_package("demo-lib", "1.6.0", ecosystem="npm")
        assert res_pkg["vulnerable"] == []
        assert res_pkg["patched_count"] == 1

        # 3. vector_search filters deleted/unembedded tombstones (cat_arr == 0) in both filtered & unfiltered paths.
        embedder = _DummyEmbedder()
        doc_id, cids_keep, _ = store.upsert_document(
            source="hacktricks",
            category="web",
            rel_path="keep.md",
            title="Keep Doc",
            url="",
            tags=["web"],
            cves=[],
            full_text="Keep body text",
            sections_with_chunks=[("S1", "Keep > S1", "Keep body text", ["Keep body text"])],
        )
        _, cids_del, _ = store.upsert_document(
            source="hacktricks",
            category="web",
            rel_path="del.md",
            title="Del Doc",
            url="",
            tags=["web"],
            cves=[],
            full_text="Keep body text",
            sections_with_chunks=[("S1", "Del > S1", "Keep body text", ["Keep body text"])],
        )
        store.conn.commit()
        vec_idx = store.open_writable_vector_index()
        vecs = embedder.embed_documents(["Keep body text", "Keep body text"])
        vec_idx.add(np.asarray([cids_keep[0], cids_del[0]], dtype=np.uint64), vecs.astype(np.float16))
        store.mark_chunks_embedded([cids_keep[0]])  # leave cids_del[0] unembedded (tombstone)
        store.save_vector_index_atomic(vec_idx)

        q_vec = embedder.embed_query("Keep body text")
        assert [k for k, _ in store.vector_search(q_vec, exclude_categories=("cve",), limit=5)] == [cids_keep[0]]
        assert [k for k, _ in store.vector_search(q_vec, limit=5)] == [cids_keep[0]]

        # 4. compact_redundant_full_text clears full_text and read_section reconstructs from sections.
        store.conn.execute("UPDATE documents SET full_text = 'Keep body text' WHERE id = ?", (doc_id,))
        store.conn.commit()
        cleared = store.compact_redundant_full_text()
        assert cleared >= 1
        assert store.conn.execute("SELECT full_text FROM documents WHERE id = ?", (doc_id,)).fetchone()[0] == ""
        doc_read = store.read_section(doc_id)
        assert doc_read is not None and "Keep body text" in doc_read["content"]
    finally:
        store.close()

    # 5. --lock-timeout fast-fails with exit code 3 and busy JSON when .ingest.lock is held.
    lock_dir = tmp_path / "lockdb"
    lock_dir.mkdir()
    fd = os.open(str(lock_dir / ".ingest.lock"), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        proc = subprocess.run(
            [sys.executable, "-m", "secrag.ingest", "--data-dir", str(lock_dir), "--lock-timeout", "0.2", "--ensure-schema"],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])},
        )
        assert proc.returncode == 3
        payload = json.loads(proc.stderr.strip().splitlines()[-1])
        assert payload["code"] == "busy"
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_mcp_return_improvements_m1_m2_m3_m5(tmp_path, monkeypatch):
    """Verify M1 (OSV/diversification/affected_pkgs), M2 (compound ranges/eco/actionable_refs), M3 (tags/KEV/nav), and M5a (Pydantic schema metadata)."""
    import asyncio
    import secrag.server as srv
    from secrag.versions import version_in_range

    assert version_in_range("2.2.1", introduced=">= 2.2.0, < 2.2.3") is True
    assert version_in_range("2.2.3", introduced=">= 2.2.0, < 2.2.3") is False
    assert version_in_range("1.0", introduced="'0'", fixed="1.5") is True
    assert version_in_range("1.0", introduced="unsupported_range_token") is None

    store = KnowledgeStore(data_dir=tmp_path)
    try:
        # 1. Seed OSV-2021-1809 alongside unrelated CVE-2021-1809 to verify no prefix coercion.
        store.upsert_document(
            source="cvelist-v5",
            category="cve",
            rel_path="cve-2021-1809.md",
            title="CVE-2021-1809 Apple iOS",
            url="",
            tags=["cve"],
            cves=["CVE-2021-1809"],
            full_text="# CVE-2021-1809 Apple iOS",
            sections_with_chunks=[("Summary", "CVE-2021-1809", "Apple iOS bug", ["CVE-2021-1809 Apple iOS bug"])],
            cve_entries=[("CVE-2021-1809", "high", False, "Apple iOS bug")],
        )
        osv_doc, _, _ = store.upsert_document(
            source="osv-advisories",
            category="cve",
            rel_path="osv-2021-1809.md",
            title="OSV-2021-1809 ujson heap overflow",
            url="https://osv.dev/vulnerability/OSV-2021-1809",
            tags=["osv", "CWE-122"],
            cves=["OSV-2021-1809"],
            full_text="# OSV-2021-1809 ujson heap buffer overflow",
            sections_with_chunks=[("Details", "OSV-2021-1809", "ujson PyPI overflow", ["OSV-2021-1809 ujson PyPI overflow"])],
            cve_entries=[("OSV-2021-1809", "high", False, "ujson PyPI overflow")],
            package_entries=[
                ("CVE-2026-10001", "CVE-2021-44228", "https://wordpress.org/plugins", "elementor", ">= 3.0.0, < 3.12.0", "", "", "high", "Elementor compound range"),
            ],
        )

        # 2. Seed CVE-2021-44228 across 6 nuclei records + 1 metasploit + 1 advisory_packages.
        for i in range(6):
            store.upsert_document(
                source="nuclei",
                category="cve",
                rel_path=f"nuc-{i}.md",
                title=f"CVE-2021-44228 Nuclei {i}",
                url="",
                tags=["nuclei"],
                cves=["CVE-2021-44228"],
                full_text=f"CVE-2021-44228 template {i}",
                sections_with_chunks=[("Template", f"Nuc {i}", f"CVE-2021-44228 template {i}", [f"CVE-2021-44228 template {i}"])],
                cve_entries=[("CVE-2021-44228", "critical", False, f"nuclei {i}")],
            )
        msf_doc, _, _ = store.upsert_document(
            source="metasploit-docs",
            category="exploits",
            rel_path="msf-log4j.md",
            title="CVE-2021-44228 Metasploit",
            url="",
            tags=["exploit", "T1190"],
            cves=["CVE-2021-44228"],
            full_text="CVE-2021-44228 metasploit exploit module",
            sections_with_chunks=[("Module", "MSF", "CVE-2021-44228 metasploit", ["CVE-2021-44228 metasploit"])],
            cve_entries=[("CVE-2021-44228", "critical", True, "Log4Shell MSF"), ("GHSA-jfh8-c2jp-5v3q", "critical", False, "alias")],
            package_entries=[
                ("GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228", "maven", "org.apache.logging.log4j:log4j-core", "2.0-beta9", "2.15.0", "", "critical", "Log4j RCE"),
            ],
        )
        store.upsert_epss_rows([("CVE-2021-44228", 0.97, 0.99, "v4", "2026-12-01")])

        # 3. Seed multi-section doc with tags for kb_read_section sibling navigation & tags.
        multi_doc, _, _ = store.upsert_document(
            source="hacktricks",
            category="web",
            rel_path="multi.md",
            title="Multi Section Guide",
            url="",
            tags=["web", "CWE-79"],
            cves=["CVE-2021-44228"],
            full_text="# A\nFirst\n# B\nSecond\n# C\nThird",
            sections_with_chunks=[
                ("Intro", "Guide > Intro", "First section", ["First section"]),
                ("Bypass", "Guide > Bypass", "Second section payload", ["Second section payload"]),
                ("Ref", "Guide > Ref", "Third section", ["Third section"]),
            ],
        )
        store.conn.commit()
    finally:
        store.close()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    monkeypatch.setenv("SECRAG_DISABLE_RERANKER", "1")
    retr = HybridRetriever(store=ro, embedder=_DummyEmbedder())
    try:
        osv_res = ro.lookup_cve("OSV-2021-1809")
        assert osv_res["cve_id"] == "OSV-2021-1809"
        assert osv_res["match_count"] == 1
        assert osv_res["matches"][0]["source"] == "osv-advisories"
        assert ro.lookup_cve("DSA-2021-1809")["match_count"] == 0

        # M1: diversification keeps metasploit-docs even with 6 nuclei rows, plus 1 hacktricks doc -> 8 total.
        lk = ro.lookup_cve("CVE-2021-44228", limit=4)
        assert any(m["source"] == "metasploit-docs" for m in lk["matches"])
        assert lk["total_indexed"] == 8
        assert "GHSA-JFH8-C2JP-5V3Q" in lk["linked_advisories"]
        assert any(p["package_name"] == "org.apache.logging.log4j:log4j-core" for p in lk["affected_packages"])

        # M2: ecosystem="wordpress" resolves https://wordpress.org/plugins and compound range in introduced + actionable_refs.
        pkg_res = ro.check_package("elementor", "3.10.0", ecosystem="wordpress")
        assert pkg_res["vulnerable_count"] == 1
        assert "nuclei" in pkg_res["vulnerable"][0]["actionable_refs"]
        assert "metasploit-docs" in pkg_res["vulnerable"][0]["actionable_refs"]

        # M1/M3: OSV Stage 1c + intent classification + server rendering + sibling navigation.
        sres = retr.search("OSV-2021-1809", use_reranker=False)
        assert sres["intent"] == "cve" and sres["results"] and sres["results"][0]["source"] == "osv-advisories"

        monkeypatch.setattr(srv, "_store", ro)
        monkeypatch.setattr(srv, "_retriever", retr)

        search_txt = srv.kb_search("Multi Section Guide", top_k=2)
        assert "| tags: web" in search_txt or "| tags: CWE-79" in search_txt
        cve_search_txt = srv.kb_search("metasploit", top_k=2)
        assert "KEV" in cve_search_txt and "EPSS 97%" in cve_search_txt

        multi_sec_ids = [
            int(r[0])
            for r in ro.conn.execute(
                "SELECT id FROM sections WHERE doc_id = ? ORDER BY section_idx ASC",
                (multi_doc,),
            ).fetchall()
        ]
        sec_txt = srv.kb_read_section(multi_doc, section_id=multi_sec_ids[1])
        assert "- tags: web CWE-79" in sec_txt
        assert f"section 2/3 | prev: `section_id={multi_sec_ids[0]}`" in sec_txt
        assert f"next: `section_id={multi_sec_ids[2]}`" in sec_txt

        lk_txt = srv.kb_lookup_cve("CVE-2021-44228", limit=4)
        assert "Indexed records: **8** total" in lk_txt
        assert "Linked advisories:" in lk_txt and "Affected packages:" in lk_txt

        pkg_txt = srv.kb_check_package("elementor", "3.10.0", ecosystem="wordpress")
        assert "| refs: nuclei, metasploit-docs" in pkg_txt

        # M5a: MCP tool schemas carry parameter descriptions, enum, and bounds.
        tools = asyncio.run(srv.mcp.list_tools())
        by_name = {t.name: t.input_schema for t in tools}
        assert "description" in by_name["kb_search"]["properties"]["query"]
        assert by_name["kb_search"]["properties"]["top_k"].get("maximum") == 8
        assert "enum" in by_name["kb_search"]["properties"]["focus"] or "anyOf" in by_name["kb_search"]["properties"]["focus"]
    finally:
        ro.close()


def test_review_round1_reverse_aliases_and_unparsed_priority(tmp_path):
    store = KnowledgeStore(data_dir=tmp_path)
    try:
        earlier_cves = [f"CVE-2020-{i:04d}" for i in range(1, 16)]
        all_cves = earlier_cves + ["CVE-2024-9999"]
        store.upsert_document(
            source="hackerone-disclosed",
            category="writeups",
            rel_path="reverse_alias.md",
            title="GHSA-zzzz-zzzz-zzzz Multi-CVE Writeup",
            url="",
            tags=["writeup"],
            cves=all_cves,
            full_text="# GHSA-zzzz-zzzz-zzzz\nAffects CVE-2024-9999 alongside historical CVEs.",
            sections_with_chunks=[("Overview", "Overview", "References CVE-2024-9999 and GHSA-zzzz-zzzz-zzzz.", ["References CVE-2024-9999 and GHSA-zzzz-zzzz-zzzz."])],
            cve_entries=[(c, "high", False, f"ref {c}") for c in all_cves] + [("GHSA-ZZZZ-ZZZZ-ZZZZ", "high", False, "alias")],
        )
        store.upsert_document(
            source="ghsa-advisories",
            category="cve",
            rel_path="mixed_unparsed.md",
            title="GHSA-1111-2222-3333 mixed range advisory",
            url="",
            tags=["cve"],
            cves=["CVE-2024-8801"],
            full_text="# GHSA-1111-2222-3333\nMixed parsed and unparsed branches.",
            sections_with_chunks=[("Summary", "Summary", "Low unparsed branch.", ["Low unparsed branch."])],
            cve_entries=[("CVE-2024-8801", "low", False, "mixed"), ("GHSA-1111-2222-3333", "low", False, "mixed")],
            package_entries=[
                ("GHSA-1111-2222-3333", "CVE-2024-8801", "npm", "mixpkg", "1.0.0", "1.2.0", "", "low", "patched branch"),
                ("GHSA-1111-2222-3333", "CVE-2024-8801", "npm", "mixpkg", "custom-branch", "", "", "low", "unparsed branch"),
            ],
        )
        store.upsert_document(
            source="ghsa-advisories",
            category="cve",
            rel_path="unparsed_priority.md",
            title="CVE-2024-8802 critical KEV unparsed advisory",
            url="",
            tags=["cve"],
            cves=["CVE-2024-8802"],
            full_text="# GHSA-4444-5555-6666\nCritical unparsed advisory.",
            sections_with_chunks=[("Summary", "Summary", "Critical KEV unparsed branch.", ["Critical KEV unparsed branch."])],
            cve_entries=[("CVE-2024-8802", "critical", True, "critical kev"), ("GHSA-4444-5555-6666", "critical", True, "critical kev")],
            package_entries=[
                ("GHSA-4444-5555-6666", "CVE-2024-8802", "npm", "mixpkg", "edge-tag", "", "", "critical", "critical kev unparsed"),
            ],
        )
        for j in range(5):
            adv = f"GHSA-000{j}-0000-0000"
            store.upsert_document(
                source="ghsa-advisories",
                category="cve",
                rel_path=f"unparsed_low_{j}.md",
                title=f"{adv} low unparsed",
                url="",
                tags=["cve"],
                cves=[],
                full_text=f"# {adv}\nLow unparsed.",
                sections_with_chunks=[("Summary", "Summary", "Low unparsed.", ["Low unparsed."])],
                cve_entries=[(adv, "low", False, f"low unparsed {j}")],
                package_entries=[
                    (adv, "", "npm", "mixpkg", f"branch-{j}", "", "", "low", f"low unparsed {j}"),
                ],
            )
        store.conn.commit()
    finally:
        store.close()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    try:
        lk = ro.lookup_cve("CVE-2024-9999")
        assert "GHSA-ZZZZ-ZZZZ-ZZZZ" in lk["linked_advisories"]

        pkg = ro.check_package("mixpkg", "2.0.0", ecosystem="npm")
        assert pkg["unparsed_count"] == 7
        assert len(pkg["unparsed"]) == 5
        assert pkg["unparsed"][0]["advisory_id"] == "GHSA-4444-5555-6666"
        mix_entry = next(u for u in pkg["unparsed"] if u["advisory_id"] == "GHSA-1111-2222-3333")
        assert mix_entry["introduced"] == "custom-branch"
    finally:
        ro.close()


def test_invariant_counterexamples_versions_chunker_cve_v5():
    from secrag.chunker import _split_section_to_chunks, parse_cve_v5_json
    from secrag.versions import version_in_range

    # 1. Single-version CVE v5 record must NOT become unbounded [2.4.50, +inf).
    raw = {
        "cveMetadata": {"cveId": "CVE-2025-99999", "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "descriptions": [{
                    "lang": "en",
                    "value": "Path traversal flaw in Apache HTTP Server 2.4.50 allows remote attackers to read arbitrary files.",
                }],
                "affected": [{
                    "vendor": "apache",
                    "product": "httpd",
                    "versions": [{"version": "2.4.50", "status": "affected"}],
                }],
            }
        },
    }
    parsed = parse_cve_v5_json(raw, "cves/2025/CVE-2025-99999.json")
    assert parsed is not None
    _, _, _, _, intro, fix, last_aff, _, _ = parsed["package_entries"][0]
    assert intro == "2.4.50" and fix == "" and last_aff == "2.4.50"
    assert version_in_range("2.4.50", intro, fix, last_aff) is True
    assert version_in_range("2.4.99", intro, fix, last_aff) is False

    # 2. >= prefix with explicit fixed upper bound must evaluate deterministically.
    assert version_in_range("1.5.0", introduced=">=1.0.0", fixed="2.0.0") is True
    assert version_in_range("2.0.0", introduced=">=1.0.0", fixed="2.0.0") is False

    # 3. _split_section_to_chunks must honor hard_max and not overlap tilde code fences.
    chunks = _split_section_to_chunks("a" * 200 + "\n\n" + "b" * 1850, target=1400, hard_max=1900)
    assert all(len(c) <= 1900 for c in chunks)
    tilde_chunks = _split_section_to_chunks("x" * 900 + "\n\n~~~sh\nid\n~~~\n\n" + "z" * 1000, target=1400, hard_max=1900)
    assert len(tilde_chunks) == 2 and "~~~sh" not in tilde_chunks[1]


def test_secrag_focus_aliases_fuzzy_suggestions_and_stats_readiness(tmp_path, monkeypatch):
    import secrag.server as srv
    from secrag.embeddings import LocalEmbedder, LocalReranker

    store = KnowledgeStore(data_dir=tmp_path)
    try:
        store.upsert_document(
            source="artex-playbooks",
            category="writeups",
            rel_path="oauth_pkce.md",
            title="OAuth PKCE Redirect Playbook",
            url="",
            tags=["oauth", "bounty"],
            cves=[],
            full_text="# OAuth PKCE\nValidate redirect_uri exact matching and PKCE S256 enforcement.",
            sections_with_chunks=[("Checks", "Checks", "Validate redirect_uri exact matching and PKCE S256 enforcement.", ["Validate redirect_uri exact matching and PKCE S256 enforcement."])],
        )
        store.conn.commit()
    finally:
        store.close()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    monkeypatch.setattr(srv, "_store", ro)
    monkeypatch.setattr(srv, "_retriever", HybridRetriever(store=ro, embedder=LocalEmbedder(), reranker=LocalReranker()))
    try:
        # Focus aliases ("bugbounty" -> "bounty", "all" -> "") must be accepted cleanly.
        res_alias = srv.kb_search("OAuth PKCE redirect_uri", focus="bugbounty")
        assert "Found 1 match" in res_alias
        res_all = srv.kb_search("OAuth PKCE redirect_uri", focus="all")
        assert "Found 1 match" in res_all

        # Unknown source/focus gives fuzzy "Did you mean" hint.
        bad_src = srv.kb_search("OAuth", source="artex-playbook")
        assert "Did you mean:" in bad_src and "artex-playbooks" in bad_src
        bad_foc = srv.kb_search("OAuth", focus="bounti")
        assert "Did you mean:" in bad_foc and "bounty" in bad_foc

        # kb_stats reports retrieval mode and model readiness.
        st_txt = srv.kb_stats()
        assert "Retrieval mode:" in st_txt and "Embedder warm:" in st_txt and "Reranker warm:" in st_txt
    finally:
        ro.close()


def test_lossless_zlib_compression_dedup_and_contentless_fts_maintenance(tmp_path):
    from secrag.playbooks import delete_playbook, ingest_playbook_file
    from secrag.storage import _ZLIB_MAGIC, _compress_text, _decompress_text

    # 1. Threshold & round-trip helpers
    assert _compress_text("") == ""
    short = "short string < 64 bytes"
    assert _compress_text(short) == short
    assert _decompress_text(short) == short
    assert _decompress_text(None) == ""

    long_text = ("SQL injection via \"union select\" and CVE-2024-9999 bypass. " * 6).strip()
    comp = _compress_text(long_text)
    assert isinstance(comp, bytes) and comp.startswith(_ZLIB_MAGIC)
    assert len(comp) < len(long_text.encode("utf-8"))
    assert _decompress_text(comp) == long_text

    # Incompressible short-ish random ASCII stays str when zlib+magic is not smaller
    incomp = "".join(chr(33 + ((i * 37 + 11) % 90)) for i in range(64))
    assert _compress_text(incomp) == incomp or isinstance(_compress_text(incomp), bytes)
    assert _decompress_text(_compress_text(incomp)) == incomp

    # 2. upsert_document deduplication, compression, char_len, content_hash='', and contentless FTS5
    store = KnowledgeStore(data_dir=tmp_path)
    try:
        sec1 = ("SSTI Jinja2 payload " * 8).strip()
        sec2_part1 = ("OAuth PKCE redirect_uri bypass " * 8).strip()
        sec2_part2 = ("Second chunk for multi-chunk section " * 8).strip()
        sec2 = sec2_part1 + "\n\n" + sec2_part2
        full_with_extra = sec1 + "\n\n" + sec2 + "\n\nExtra trailing advisory metadata " * 5

        doc_id, cids, _ = store.upsert_document(
            source="hacktricks",
            category="web",
            rel_path="compressed.md",
            title="Compressed Multi-Section",
            url="https://example.invalid/compressed",
            tags=["ssti", "oauth"],
            cves=["CVE-2024-9999"],
            full_text=full_with_extra,
            sections_with_chunks=[
                ("Sec1", "Doc > Sec1", sec1, [sec1]),
                ("Sec2", "Doc > Sec2", sec2, [sec2_part1, sec2_part2]),
            ],
            cve_entries=[("CVE-2024-9999", "HIGH", True, "Summary CVE-2024-9999")],
        )
        store.conn.commit()

        # Verify raw DB representation
        doc_raw = store.conn.execute("SELECT full_text FROM documents WHERE id = ?", (doc_id,)).fetchone()[0]
        assert isinstance(doc_raw, bytes) and doc_raw.startswith(_ZLIB_MAGIC)

        sec_rows = store.conn.execute(
            "SELECT id, content, char_len FROM sections WHERE doc_id = ? ORDER BY section_idx ASC",
            (doc_id,),
        ).fetchall()
        # Sec1 is 1-chunk exact match -> content='' and char_len=len(sec1)
        assert sec_rows[0]["content"] == ""
        assert int(sec_rows[0]["char_len"]) == len(sec1)
        # Sec2 has 2 chunks -> zlib compressed content and char_len=len(sec2)
        assert isinstance(sec_rows[1]["content"], bytes) and sec_rows[1]["content"].startswith(_ZLIB_MAGIC)
        assert int(sec_rows[1]["char_len"]) == len(sec2)

        ch_rows = store.conn.execute("SELECT id, content, content_hash FROM chunks WHERE doc_id = ?", (doc_id,)).fetchall()
        assert len(ch_rows) == 3
        for cr in ch_rows:
            assert isinstance(cr["content"], bytes) and cr["content"].startswith(_ZLIB_MAGIC)
            assert cr["content_hash"] == ""

        # Verify WITHOUT ROWID & redundant indexes absent
        idx_names = {
            r["name"] for r in store.conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'").fetchall()
        }
        assert "idx_cve_lookup" not in idx_names
        assert "idx_documents_source" not in idx_names
        assert "idx_cve_epss_score" not in idx_names
        assert "WITHOUT ROWID" in store.conn.execute("SELECT sql FROM sqlite_master WHERE name='cve_index'").fetchone()[0].upper()
        assert "WITHOUT ROWID" in store.conn.execute("SELECT sql FROM sqlite_master WHERE name='cve_epss'").fetchone()[0].upper()

        # Verify reads & quoted phrase FTS5 queries decode transparently
        assert store._load_document_text(doc_id) == full_with_extra
        r1 = store.read_section(doc_id, section_id=int(sec_rows[0]["id"]))
        assert r1["content"] == sec1
        r2 = store.read_section(doc_id, section_id=int(sec_rows[1]["id"]))
        assert r2["content"] == sec2
        r_ov = store.read_section(doc_id)
        assert [o["chars"] for o in r_ov["outline"]] == [len(sec1), len(sec2)]

        # Quoted phrase search on contentless_delete=1 (detail=full)
        phrase_sql = store.conn.execute(
            "SELECT rowid FROM chunks_fts WHERE chunks_fts MATCH ?", ('"redirect_uri bypass"',)
        ).fetchall()
        assert len(phrase_sql) == 1 and int(phrase_sql[0][0]) == cids[1]
        assert store.conn.execute(
            "SELECT rowid FROM chunks_fts WHERE chunks_fts MATCH ?", ('"bypass redirect_uri"',)
        ).fetchall() == []
        phrase_hits2 = store.fts_search("redirect_uri bypass")
        assert len(phrase_hits2) == 1 and phrase_hits2[0][0] == cids[1]

        # lookup_cve _hydrate_index_rows works against deduped & compressed sections
        cve_res = store.lookup_cve("CVE-2024-9999")
        assert cve_res["match_count"] == 1
        assert "SSTI Jinja2 payload" in cve_res["matches"][0]["excerpt"]

        # iter_unembedded_chunks & get_chunks_by_ids decompress cleanly
        batches = list(store.iter_unembedded_chunks(batch_size=10, doc_ids=[doc_id]))
        assert len(batches) == 1 and len(batches[0]) == 3
        assert sec1 in batches[0][0][1]
        by_ids = store.get_chunks_by_ids(cids)
        assert by_ids[cids[0]].content == sec1
        assert by_ids[cids[1]].content == sec2_part1

        # Matching full_text == joined clears full_text to '' immediately
        doc2_body = ("unique_old_omega matching full_text " * 5).strip()
        doc2_id, doc2_cids, _ = store.upsert_document(
            source="hacktricks",
            category="web",
            rel_path="matching.md",
            title="Matching Doc",
            url="",
            tags=["web"],
            cves=[],
            full_text=doc2_body,
            sections_with_chunks=[("Body", "Body", doc2_body, [doc2_body])],
        )
        store.conn.commit()
        assert store.conn.execute("SELECT full_text FROM documents WHERE id = ?", (doc2_id,)).fetchone()[0] == ""
        assert store._load_document_text(doc2_id) == doc2_body

        # Python FTS cleanup on upsert replace, delete_document, prune_missing_source_docs, delete_playbook
        store.upsert_document(
            source="hacktricks",
            category="web",
            rel_path="matching.md",
            title="Matching Doc",
            url="",
            tags=["web"],
            cves=[],
            full_text="Replaced unique_token_alpha content here " * 3,
            sections_with_chunks=[("Body", "Body", "Replaced unique_token_alpha content here " * 3, ["Replaced unique_token_alpha content here " * 3])],
        )
        store.conn.commit()
        assert store.fts_search("unique_old_omega") == []
        assert len(store.fts_search("unique_token_alpha")) == 1

        # delete_document cleans FTS & queues deleted_vectors
        store.mark_chunks_embedded(cids[:1])
        d_res = store.delete_document(doc_id)
        assert d_res["deleted"] is True and d_res["removed_chunks"] == 3 and d_res["removed_vectors"] == 1
        assert store.fts_search('"redirect_uri bypass"') == []
        assert cids[0] in store.get_deleted_vector_ids()

        # prune_missing_source_docs cleans FTS
        assert store.prune_missing_source_docs("hacktricks", {"keep-other.md"}) == 1
        assert store.fts_search("unique_token_alpha") == []

        # delete_playbook cleans FTS too
        pb = tmp_path / "pb.md"
        pb.write_text("# Playbook Title\n\nDetailed unique_playbook_xylophone exploitation steps for testing.", encoding="utf-8")
        ingest_playbook_file(store, pb, rel_path="pb.md")
        assert len(store.fts_search("unique_playbook_xylophone")) == 1
        del_pb = delete_playbook(store, "pb.md")
        assert del_pb["deleted"] is True
        assert store.fts_search("unique_playbook_xylophone") == []
    finally:
        store.close()


def test_compact_storage_legacy_migration_and_cli(tmp_path, monkeypatch):
    import sqlite3
    import sys
    from secrag import ingest as ing
    from secrag.storage import _ZLIB_MAGIC

    # Build a legacy-schema DB manually before opening KnowledgeStore
    db_path = tmp_path / "kb.sqlite"
    c = sqlite3.connect(str(db_path))
    c.executescript(
        """
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;
        CREATE TABLE documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL, category TEXT NOT NULL, rel_path TEXT NOT NULL,
            title TEXT NOT NULL, url TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '',
            cves TEXT NOT NULL DEFAULT '', content_hash TEXT NOT NULL, full_text TEXT NOT NULL,
            updated_at INTEGER NOT NULL, UNIQUE(source, rel_path)
        );
        CREATE INDEX idx_documents_source ON documents(source);
        CREATE INDEX idx_documents_category ON documents(category);
        CREATE TABLE sections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
            section_idx INTEGER NOT NULL, heading TEXT NOT NULL, breadcrumb TEXT NOT NULL, content TEXT NOT NULL
        );
        CREATE INDEX idx_sections_doc ON sections(doc_id, section_idx);
        CREATE TABLE chunks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
            section_id INTEGER NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
            source TEXT NOT NULL, category TEXT NOT NULL, title TEXT NOT NULL, breadcrumb TEXT NOT NULL,
            tags TEXT NOT NULL DEFAULT '', cves TEXT NOT NULL DEFAULT '', content TEXT NOT NULL,
            content_hash TEXT NOT NULL, embedded INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX idx_chunks_doc ON chunks(doc_id);
        CREATE INDEX idx_chunks_section ON chunks(section_id);
        CREATE INDEX idx_chunks_source ON chunks(source);
        CREATE INDEX idx_chunks_category ON chunks(category);
        CREATE INDEX idx_chunks_embedded ON chunks(embedded) WHERE embedded = 0;
        CREATE INDEX idx_chunks_meta_embedded ON chunks(category, source, id) WHERE embedded = 1;
        CREATE VIRTUAL TABLE chunks_fts USING fts5(
            title, breadcrumb, tags, cves, content,
            content='chunks', content_rowid='id',
            tokenize='porter unicode61 tokenchars ''-_.:/'''
        );
        CREATE VIRTUAL TABLE chunks_fts_vocab USING fts5vocab(chunks_fts, row);
        CREATE TRIGGER chunks_ai AFTER INSERT ON chunks BEGIN
            INSERT INTO chunks_fts(rowid, title, breadcrumb, tags, cves, content)
            VALUES (new.id, new.title, new.breadcrumb, new.tags, new.cves, new.content);
        END;
        CREATE TRIGGER chunks_ad AFTER DELETE ON chunks BEGIN
            INSERT INTO chunks_fts(chunks_fts, rowid, title, breadcrumb, tags, cves, content)
            VALUES ('delete', old.id, old.title, old.breadcrumb, old.tags, old.cves, old.content);
        END;
        CREATE TRIGGER chunks_au AFTER UPDATE ON chunks BEGIN
            INSERT INTO chunks_fts(chunks_fts, rowid, title, breadcrumb, tags, cves, content)
            VALUES ('delete', old.id, old.title, old.breadcrumb, old.tags, old.cves, old.content);
            INSERT INTO chunks_fts(rowid, title, breadcrumb, tags, cves, content)
            VALUES (new.id, new.title, new.breadcrumb, new.tags, new.cves, new.content);
        END;
        CREATE TABLE cve_index (
            cve_id TEXT NOT NULL,
            doc_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
            source TEXT NOT NULL, severity TEXT NOT NULL DEFAULT '', is_kev INTEGER NOT NULL DEFAULT 0,
            summary TEXT NOT NULL DEFAULT '', PRIMARY KEY (cve_id, doc_id)
        );
        CREATE INDEX idx_cve_lookup ON cve_index(cve_id);
        CREATE INDEX idx_cve_doc ON cve_index(doc_id);
        CREATE TABLE deleted_vectors (chunk_id INTEGER PRIMARY KEY);
        CREATE TABLE advisory_packages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
            advisory_id TEXT NOT NULL, cve_id TEXT NOT NULL DEFAULT '', ecosystem TEXT NOT NULL DEFAULT '',
            package_name TEXT NOT NULL, package_norm TEXT NOT NULL, introduced TEXT NOT NULL DEFAULT '',
            fixed TEXT NOT NULL DEFAULT '', last_affected TEXT NOT NULL DEFAULT '',
            severity TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE cve_epss (
            cve_id TEXT PRIMARY KEY, epss REAL NOT NULL, percentile REAL NOT NULL,
            model_version TEXT NOT NULL DEFAULT '', epss_date TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX idx_cve_epss_score ON cve_epss(epss DESC);
        CREATE TABLE ingestion_state (
            source TEXT PRIMARY KEY, phase INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'pending',
            doc_count INTEGER NOT NULL DEFAULT 0, chunk_count INTEGER NOT NULL DEFAULT 0,
            revision TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT ''
        );
        """
    )
    sec_txt = ("Legacy advisory CVE-2025-4242 details with \"exact quoted phrase\" and repeated text. " * 6).strip()
    c.execute(
        "INSERT INTO documents(id, source, category, rel_path, title, url, tags, cves, content_hash, full_text, updated_at) VALUES (1, 'cvelist-v5', 'cve', 'c1.json', 'CVE-2025-4242', '', 'cve', 'CVE-2025-4242', 'h1', ?, 1)",
        (sec_txt,),
    )
    c.execute(
        "INSERT INTO sections(id, doc_id, section_idx, heading, breadcrumb, content) VALUES (1, 1, 0, 'H', 'CVE > CVE-2025-4242', ?)",
        (sec_txt,),
    )
    c.execute(
        "INSERT INTO chunks(id, doc_id, section_id, source, category, title, breadcrumb, tags, cves, content, content_hash, embedded) VALUES (1, 1, 1, 'cvelist-v5', 'cve', 'CVE-2025-4242', 'CVE > CVE-2025-4242', 'cve', 'CVE-2025-4242', ?, 'deadbeef', 2)",
        (sec_txt,),
    )
    c.execute(
        "INSERT INTO cve_index(cve_id, doc_id, source, severity, is_kev, summary) VALUES ('CVE-2025-4242', 1, 'cvelist-v5', 'high', 1, 'Legacy CVE')"
    )
    c.execute(
        "INSERT INTO cve_epss(cve_id, epss, percentile, model_version, epss_date) VALUES ('CVE-2025-4242', 0.91, 0.99, 'v3', '2026-01-01')"
    )
    c.commit()
    c.close()

    # Open read-only against legacy DB (lacking char_len) must work cleanly too
    ro_legacy = KnowledgeStore(data_dir=tmp_path, read_only=True)
    assert ro_legacy.read_section(1)["outline"][0]["chars"] == len(sec_txt)
    ro_legacy.close()

    # Run CLI --compact
    monkeypatch.setattr(sys, "argv", ["secrag-ingest", "--data-dir", str(tmp_path), "--compact"])
    ing.main()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    try:
        assert ro.conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert int(ro.conn.execute("PRAGMA page_size").fetchone()[0]) == 16384
        idx_names = {r["name"] for r in ro.conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()}
        assert not ({"idx_cve_lookup", "idx_documents_source", "idx_cve_epss_score"} & idx_names)
        assert "idx_cve_doc" in idx_names
        assert "WITHOUT ROWID" in ro.conn.execute("SELECT sql FROM sqlite_master WHERE name='cve_index'").fetchone()[0].upper()
        assert "WITHOUT ROWID" in ro.conn.execute("SELECT sql FROM sqlite_master WHERE name='cve_epss'").fetchone()[0].upper()
        assert "contentless_delete=1" in ro.conn.execute("SELECT sql FROM sqlite_master WHERE name='chunks_fts'").fetchone()[0].lower()
        assert ro.conn.execute("SELECT full_text FROM documents WHERE id=1").fetchone()[0] == ""
        s_row = ro.conn.execute("SELECT content, char_len FROM sections WHERE id=1").fetchone()
        assert s_row["content"] == "" and int(s_row["char_len"]) == len(sec_txt)
        ch_row = ro.conn.execute("SELECT content, content_hash FROM chunks WHERE id=1").fetchone()
        assert isinstance(ch_row["content"], bytes) and ch_row["content"].startswith(_ZLIB_MAGIC)
        assert ch_row["content_hash"] == ""

        # Full parity on search, read_section, _load_document_text, lookup_cve, EPSS
        assert ro._load_document_text(1) == sec_txt
        assert ro.read_section(1, section_id=1)["content"] == sec_txt
        assert ro.read_section(1)["outline"][0]["chars"] == len(sec_txt)
        assert len(ro.fts_search('"exact quoted phrase"')) == 1
        assert ro._token_doc_freq("advisory") == 1
        lkp = ro.lookup_cve("CVE-2025-4242")
        assert lkp["is_kev"] is True and lkp["epss"]["score"] == 0.91
        assert "exact quoted phrase" in lkp["matches"][0]["excerpt"]
    finally:
        ro.close()


def test_ingest_bughunter_playbooks_offline_and_search(tmp_path):
    from secrag import ingest as ing
    from secrag import retriever as ret
    from secrag import server as srv

    skills_dir = tmp_path / "repo" / "skills"
    (skills_dir / "hunt-idor").mkdir(parents=True)
    (skills_dir / "hunt-idor" / "SKILL.md").write_text(
        "---\nname: hunt-idor\ndescription: IDOR playbook\n---\n\n"
        "## Attack Surface\n"
        "Test `/api/v1/orders/{id}` with sequential ID swapping and verify cross-tenant ownership.\n\n"
        "```bash\ncurl -s https://example.test/api/v1/orders/102 -H 'Authorization: Bearer <token>'\n```\n",
        encoding="utf-8",
    )
    (skills_dir / "hunt-graphql").mkdir(parents=True)
    (skills_dir / "hunt-graphql" / "SKILL.md").write_text(
        "---\nname: hunt-graphql\n---\n\n"
        "## Introspection & Batching\n"
        "Check GraphQL field suggestions, alias batching, and unauthenticated nested queries.\n",
        encoding="utf-8",
    )
    (skills_dir / "triage-validation").mkdir(parents=True)
    (skills_dir / "triage-validation" / "SKILL.md").write_text(
        "---\nname: triage-validation\n---\n\n"
        "## 7-Question Gate\n"
        "Every finding requires a concrete live HTTP request, in-scope root cause, and negative control.\n",
        encoding="utf-8",
    )
    # Out-of-scope non-hunt/non-methodology skill must be ignored.
    (skills_dir / "meme-coin-audit").mkdir(parents=True)
    (skills_dir / "meme-coin-audit" / "SKILL.md").write_text(
        "---\nname: meme-coin-audit\n---\n\n## Meme Coin Rug Pull Checks\nSolana SPL token checks.\n",
        encoding="utf-8",
    )

    assert "bughunter-playbooks" in srv.VALID_SOURCES
    assert "bughunter-playbooks" in ret.TACTICAL_SOURCES
    assert ret.INTENT_SOURCE_BOOSTS["bounty"]["bughunter-playbooks"] < ret.INTENT_SOURCE_BOOSTS["bounty"]["artex-playbooks"]

    kb_dir = tmp_path / "kb"
    store = KnowledgeStore(data_dir=kb_dir, read_only=False)
    try:
        added, pruned = ing._ingest_bughunter_dir(store, skills_dir)
        assert added == 3 and pruned == 0

        docs = store.conn.execute(
            "SELECT category, rel_path, url, tags FROM documents WHERE source='bughunter-playbooks' ORDER BY rel_path"
        ).fetchall()
        assert len(docs) == 3
        cats = {r["rel_path"]: r["category"] for r in docs}
        assert cats["hunt-idor/SKILL.md"] == "api"
        assert cats["hunt-graphql/SKILL.md"] == "api"
        assert cats["triage-validation/SKILL.md"] == "writeups"
        assert all("cc-by-4.0" in r["tags"] for r in docs)
        assert docs[0]["url"].startswith("https://github.com/elementalsouls/Claude-BugHunter/blob/main/skills/")

        # Idempotent re-run + prune check when a skill disappears
        added2, pruned2 = ing._ingest_bughunter_dir(store, skills_dir)
        assert added2 == 0 and pruned2 == 0

        (skills_dir / "hunt-graphql" / "SKILL.md").unlink()
        added3, pruned3 = ing._ingest_bughunter_dir(store, skills_dir)
        assert added3 == 0 and pruned3 == 1

        hr = HybridRetriever(store=store, embedder=_DummyEmbedder())
        res_all = hr.search("IDOR sequential order cross-tenant", top_k=5, use_reranker=False)
        assert any(hit["source"] == "bughunter-playbooks" for hit in res_all["results"])
        res_src = hr.search("GraphQL introspection", source="bughunter-playbooks", top_k=5, use_reranker=False)
        assert res_src["results"] == []
    finally:
        store.close()


def test_kb_stats_reports_embedder_warm_for_fe_and_mps_models(tmp_path, monkeypatch):
    import secrag.server as srv
    from secrag.embeddings import LocalEmbedder, LocalReranker

    store = KnowledgeStore(data_dir=tmp_path)
    store.close()
    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    emb = LocalEmbedder()
    rer = LocalReranker()
    monkeypatch.setattr(srv, "_store", ro)
    monkeypatch.setattr(srv, "_retriever", HybridRetriever(store=ro, embedder=emb, reranker=rer))
    try:
        assert "Embedder warm: **lazy**" in srv.kb_stats()

        emb._fe_model = object()
        assert "Embedder warm: **yes**" in srv.kb_stats()

        emb._fe_model = None
        emb._mps_model = object()
        assert "Embedder warm: **yes**" in srv.kb_stats()
    finally:
        ro.close()


def test_kb_check_package_unparsed_header_shows_truncation_count(tmp_path, monkeypatch):
    import secrag.server as srv

    store = KnowledgeStore(data_dir=tmp_path)
    try:
        for j in range(7):
            adv = f"GHSA-990{j}-1111-2222"
            store.upsert_document(
                source="ghsa-advisories",
                category="cve",
                rel_path=f"unparsed_hdr_{j}.md",
                title=f"{adv} unparsed advisory",
                url="",
                tags=["cve"],
                cves=[],
                full_text=f"# {adv}\nUnparsed range.",
                sections_with_chunks=[("Summary", "Summary", "Unparsed range.", ["Unparsed range."])],
                cve_entries=[(adv, "medium", False, f"unparsed {j}")],
                package_entries=[
                    (adv, "", "npm", "unparsedpkg", f"custom-tag-{j}", "", "", "medium", f"unparsed {j}"),
                ],
            )
        store.conn.commit()
    finally:
        store.close()

    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    monkeypatch.setattr(srv, "_store", ro)
    try:
        out = srv.kb_check_package("unparsedpkg", "2.0.0", ecosystem="npm")
        assert "## Unparsed / Indeterminate Ranges (showing top 5 of 7) (manual check recommended)" in out
        unparsed_section = out.split("## Unparsed / Indeterminate Ranges", 1)[1]
        item_lines = [ln for ln in unparsed_section.splitlines() if ln.startswith("- `GHSA-")]
        assert len(item_lines) == 5
    finally:
        ro.close()


def test_advisory_packages_artifact_norm_index_migration_and_legacy_fallback(tmp_path):
    import sqlite3
    from secrag.versions import extract_package_artifact

    assert extract_package_artifact("org.springframework.boot:spring-boot") == "spring-boot"
    assert extract_package_artifact("github.com/gin-gonic/gin") == "gin"
    assert extract_package_artifact("@babel/core") == "core"
    assert extract_package_artifact("next") == ""
    assert extract_package_artifact("foo/") == ""
    assert extract_package_artifact("a/b:c") == "c"

    # 1. Fresh DB uses idx_adv_pkg_artifact without SCAN ap.
    fresh_dir = tmp_path / "fresh"
    store = KnowledgeStore(data_dir=fresh_dir)
    try:
        store.upsert_document(
            source="ghsa-advisories",
            category="cve",
            rel_path="spring_boot.md",
            title="GHSA-aaaa-bbbb-cccc spring-boot advisory",
            url="",
            tags=["cve"],
            cves=["CVE-2024-7001"],
            full_text="# Spring Boot",
            sections_with_chunks=[("Summary", "Summary", "Spring Boot flaw.", ["Spring Boot flaw."])],
            cve_entries=[("CVE-2024-7001", "high", False, "spring boot")],
            package_entries=[
                ("GHSA-aaaa-bbbb-cccc", "CVE-2024-7001", "maven", "org.springframework.boot:spring-boot", "3.0.0", "3.0.5", "", "high", "spring flaw"),
                ("GHSA-dddd-eeee-ffff", "CVE-2024-7002", "go", "github.com/gin-gonic/gin", "1.7.0", "1.9.1", "", "high", "gin flaw"),
            ],
        )
        store.conn.commit()
    finally:
        store.close()

    ro = KnowledgeStore(data_dir=fresh_dir, read_only=True)
    try:
        res_mv = ro.check_package("spring-boot", "3.0.2", ecosystem="maven")
        assert res_mv["vulnerable_count"] == 1
        assert res_mv["vulnerable"][0]["package_name"] == "org.springframework.boot:spring-boot"

        res_go = ro.check_package("gin", "1.8.0", ecosystem="go")
        assert res_go["vulnerable_count"] == 1
        assert res_go["vulnerable"][0]["package_name"] == "github.com/gin-gonic/gin"

        plan_rows = ro.conn.execute(
            "EXPLAIN QUERY PLAN SELECT id FROM advisory_packages ap "
            "WHERE ap.artifact_norm != '' AND ap.artifact_norm = ? AND ap.ecosystem IN (?) "
            "ORDER BY ap.id ASC LIMIT 500",
            ("spring-boot", "maven"),
        ).fetchall()
        plan = " | ".join(str(r["detail"]) for r in plan_rows)
        assert "idx_adv_pkg_artifact" in plan, plan
        assert "SCAN ap" not in plan, plan
    finally:
        ro.close()

    # 2. Legacy DB (without artifact_norm column or index) stays compatible in RO mode,
    #    then migrates idempotently on RW open.
    legacy_dir = tmp_path / "legacy"
    seed = KnowledgeStore(data_dir=legacy_dir)
    try:
        seed.upsert_document(
            source="ghsa-advisories",
            category="cve",
            rel_path="legacy_spring.md",
            title="GHSA-1234-5678-9012 legacy spring-boot",
            url="",
            tags=["cve"],
            cves=["CVE-2024-7010"],
            full_text="# Legacy Spring",
            sections_with_chunks=[("Summary", "Summary", "Legacy spring.", ["Legacy spring."])],
            cve_entries=[("CVE-2024-7010", "high", False, "legacy spring")],
            package_entries=[
                ("GHSA-1234-5678-9012", "CVE-2024-7010", "maven", "org.springframework.boot:spring-boot", "3.0.0", "3.0.5", "", "high", "legacy spring flaw"),
            ],
        )
        seed.conn.commit()
    finally:
        seed.close()

    raw_conn = sqlite3.connect(legacy_dir / "kb.sqlite")
    try:
        raw_conn.executescript(
            """
            DROP INDEX IF EXISTS idx_adv_pkg_artifact;
            CREATE TABLE advisory_packages_legacy (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
                advisory_id TEXT NOT NULL,
                cve_id TEXT NOT NULL DEFAULT '',
                ecosystem TEXT NOT NULL DEFAULT '',
                package_name TEXT NOT NULL,
                package_norm TEXT NOT NULL,
                introduced TEXT NOT NULL DEFAULT '',
                fixed TEXT NOT NULL DEFAULT '',
                last_affected TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT '',
                summary TEXT NOT NULL DEFAULT ''
            );
            INSERT INTO advisory_packages_legacy(
                id, doc_id, advisory_id, cve_id, ecosystem, package_name, package_norm,
                introduced, fixed, last_affected, severity, summary
            )
            SELECT id, doc_id, advisory_id, cve_id, ecosystem, package_name, package_norm,
                   introduced, fixed, last_affected, severity, summary
            FROM advisory_packages;
            DROP TABLE advisory_packages;
            ALTER TABLE advisory_packages_legacy RENAME TO advisory_packages;
            CREATE INDEX idx_adv_pkg_norm ON advisory_packages(package_norm, ecosystem);
            CREATE INDEX idx_adv_pkg_doc ON advisory_packages(doc_id);
            """
        )
        raw_conn.commit()
    finally:
        raw_conn.close()

    legacy_ro = KnowledgeStore(data_dir=legacy_dir, read_only=True)
    try:
        assert not legacy_ro._has_advisory_artifact_index()
        res_legacy = legacy_ro.check_package("spring-boot", "3.0.2", ecosystem="maven")
        assert res_legacy["vulnerable_count"] == 1
    finally:
        legacy_ro.close()

    migrated_rw = KnowledgeStore(data_dir=legacy_dir, read_only=False)
    try:
        assert migrated_rw._has_advisory_artifact_index()
        # Idempotent second call must be a no-op.
        assert migrated_rw._ensure_advisory_artifact_column_and_index() == 0
    finally:
        migrated_rw.close()

    migrated_ro = KnowledgeStore(data_dir=legacy_dir, read_only=True)
    try:
        assert migrated_ro._has_advisory_artifact_index()
        res_after = migrated_ro.check_package("spring-boot", "3.0.2", ecosystem="maven")
        assert res_after["vulnerable_count"] == 1
        plan_rows = migrated_ro.conn.execute(
            "EXPLAIN QUERY PLAN SELECT id FROM advisory_packages ap "
            "WHERE ap.artifact_norm != '' AND ap.artifact_norm = ? AND ap.ecosystem IN (?) "
            "ORDER BY ap.id ASC LIMIT 500",
            ("spring-boot", "maven"),
        ).fetchall()
        plan = " | ".join(str(r["detail"]) for r in plan_rows)
        assert "idx_adv_pkg_artifact" in plan, plan
    finally:
        migrated_ro.close()


def test_ro_connection_pragmas_and_compact_tool_schemas(tmp_path):
    import secrag.server as srv

    store = KnowledgeStore(data_dir=tmp_path)
    store.close()
    ro = KnowledgeStore(data_dir=tmp_path, read_only=True)
    try:
        cache_sz = int(ro.conn.execute("PRAGMA cache_size").fetchone()[0])
        mmap_sz = int(ro.conn.execute("PRAGMA mmap_size").fetchone()[0])
        assert cache_sz == -16384
        assert mmap_sz == 536870912
    finally:
        ro.close()

    search_doc = srv.kb_search.__doc__ or ""
    assert "~482k docs" not in search_doc
    assert "Optional category:" not in search_doc
    assert "Optional focus:" not in search_doc
    assert "Top sources:" not in search_doc

    pkg_doc = srv.kb_check_package.__doc__ or ""
    assert "Optional ecosystem:" not in pkg_doc








