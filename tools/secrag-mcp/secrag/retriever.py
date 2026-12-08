"""3-stage Hybrid Retriever: SQLite FTS5 BM25 + USearch HNSW + RRF + Cross-Encoder Reranker."""

from __future__ import annotations

from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
import math
import os
import re
import threading
import time
from typing import Optional

from .embeddings import LocalEmbedder, LocalReranker
from .storage import (
    CacheSignature,
    KnowledgeStore,
    extract_cves,
    extract_ghsa_ids,
    extract_mitre_ids,
    extract_osv_ids,
)

RRF_K = 60
SEARCH_CACHE_MAX = 128
VALID_CATEGORIES = {
    "web", "api", "cloud", "ad", "privesc", "mobile", "network",
    "binary", "cve", "mitre", "detection", "exploits", "writeups", "threat-intel", "general",
}

_VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)?\b")
_CVE_YEAR_RE = re.compile(r"\bCVE-(20\d{2})-\d{4,7}\b", re.IGNORECASE)

VALID_FOCUSES = {"bounty", "exploit", "whitebox", "cloud", "ad", "mobile", "bypass", "cve"}

_INTENT_KEYWORDS: dict[str, tuple[str, ...]] = {
    "mobile": (
        "ios", "android", "mobile", "deeplink", "deep link", "universal link",
        "universal links", "applink", "app link", "webview", "wkwebview",
        "urlscheme", "custom scheme", "intent redirection", "exported activity",
        "apk", "ipa", "frida", "mastg", "masvs", "plist", "keychain",
        "trustedurivalidator", "apple-app-site-association",
    ),
    "bounty": (
        "bounty", "writeup", "hackerone", "chain", "account takeover", "ato",
        "idor", "bola", "bfla", "business logic", "race condition", "toctou",
        "single-packet", "cache poisoning", "cache deception", "wcd", "wcp",
        "cpdos", "unkeyed", "request smuggling", "desync", "cl.te", "te.cl",
        "oauth", "oidc", "openid", "return_to", "pkce", "saml", "sso",
        "prototype pollution", "dom clobbering", "postmessage", "cors", "cswsh",
        "graphql", "jwt", "webhook", "mass assignment", "open redirect",
        "subdomain takeover", "host header", "coupon", "checkout", "billing",
        "mxss", "mutation xss", "dompurify",
    ),
    "whitebox": (
        "whitebox", "source code", "semgrep", "sink", "ast", "npm", "pypi",
        "maven", "composer", "packagist", "rubygems", "nuget", "crates",
        "package.json", "requirements.txt", "go.mod", "express", "nextjs",
        "next.js", "django", "flask", "spring", "laravel", "rails", "webpack",
        "middleware", "dependency", "ghsa", "bundle",
    ),
    "cloud": (
        "aws", "iam", "s3", "cognito", "sts", "lambda", "eks", "ec2", "imds",
        "imdsv2", "gcp", "azure", "entra", "kubernetes", "k8s", "rbac",
        "helm", "container", "docker", "terraform", "github actions", "cloud",
        "cloudfront", "akamai", "fastly", "cloudflare", "cdn", "acm", "alb",
        "api gateway", "x-amz", "dangling cname",
    ),
    "ad": (
        "active directory", "kerberos", "adcs", "esc1", "esc4", "esc8",
        "ntlm", "relay", "bloodhound", "dcsync", "kerberoast", "asreproast",
        "rbcd", "delegation", "gpo", "ldap", "smb", "golden ticket", "silver ticket",
    ),
    "bypass": (
        "bypass", "waf", "filter", "evasion", "csp", "sandbox", "without",
        "obfuscate", "encoding", "blacklist", "allowlist", "blocked", "403",
    ),
    "exploit": (
        "exploit", "poc", "rce", "metasploit", "nuclei", "vulhub", "0day",
        "unauthenticated", "pre-auth", "deserialization", "jndi", "gadget",
    ),
}

# Pre-compiled word-boundary patterns so short tokens like "ato", "rce", or "sts"
# never false-match inside unrelated words ("TrustedUriValidator", "source", "requests").
_INTENT_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    intent: tuple(
        re.compile(r"(?<![a-z0-9])" + re.escape(kw) + r"(?![a-z0-9])")
        for kw in kws
    )
    for intent, kws in _INTENT_KEYWORDS.items()
}

# Intent-specific source boosts applied cleanly after cross-encoder sigmoid scoring.
INTENT_SOURCE_BOOSTS: dict[str, dict[str, float]] = {
    "mobile": {
        "artex-playbooks": 0.10,
        "mobile-security": 0.10,
        "owasp": 0.08,
        "hacktricks": 0.08,
        "hackerone-disclosed": 0.07,
        "bugbounty-writeups": 0.06,
        "the-hacker-recipes": 0.04,
    },
    "bounty": {
        "artex-playbooks": 0.11,
        "portswigger-research": 0.10,
        "bughunter-playbooks": 0.09,
        "assetnote-research": 0.09,
        "oauth-auth": 0.09,
        "hackerone-disclosed": 0.09,
        "portswigger-labs": 0.09,
        "web-research": 0.09,
        "api-security": 0.08,
        "bounty-methodology": 0.07,
        "bugbounty-writeups": 0.07,
        "hacktricks": 0.05,
        "mobile-security": 0.05,
        "payloads": 0.05,
        "owasp": 0.04,
    },
    "whitebox": {
        "semgrep-rules": 0.10,
        "ghsa-advisories": 0.10,
        "artex-playbooks": 0.08,
        "osv-advisories": 0.08,
        "bughunter-playbooks": 0.05,
        "assetnote-research": 0.07,
        "oauth-auth": 0.06,
        "api-security": 0.06,
        "portswigger-research": 0.06,
        "web-research": 0.06,
        "vulhub-pocs": 0.06,
        "portswigger-labs": 0.05,
        "hackerone-disclosed": 0.05,
    },
    "cloud": {
        "hacking-the-cloud": 0.10,
        "hacktricks-cloud": 0.09,
        "artex-playbooks": 0.08,
        "bughunter-playbooks": 0.06,
        "the-hacker-recipes": 0.06,
        "payloads": 0.04,
        "hackerone-disclosed": 0.04,
    },
    "ad": {
        "the-hacker-recipes": 0.10,
        "payloads": 0.08,
        "hacktricks": 0.06,
        "privesc-bins": 0.06,
        "atomic-red-team": 0.05,
    },
    "bypass": {
        "artex-playbooks": 0.10,
        "portswigger-research": 0.09,
        "bughunter-playbooks": 0.08,
        "payloads": 0.09,
        "web-research": 0.09,
        "oauth-auth": 0.08,
        "portswigger-labs": 0.08,
        "assetnote-research": 0.07,
        "hacktricks": 0.07,
        "bounty-methodology": 0.07,
        "api-security": 0.06,
        "hackerone-disclosed": 0.06,
        "bugbounty-writeups": 0.06,
    },
    "exploit": {
        "vulhub-pocs": 0.10,
        "assetnote-research": 0.08,
        "metasploit-docs": 0.08,
        "nuclei": 0.08,
        "cisa-kev": 0.08,
        "exploitdb": 0.06,
        "ghsa-advisories": 0.06,
        "osv-advisories": 0.05,
        "hackerone-disclosed": 0.05,
    },
    "cve": {
        "cisa-kev": 0.10,
        "vulhub-pocs": 0.09,
        "ghsa-advisories": 0.09,
        "osv-advisories": 0.08,
        "nuclei": 0.08,
        "metasploit-docs": 0.07,
        "hackerone-disclosed": 0.06,
        "trickest-cve": 0.04,
    },
}


def _cve_recency_boost(cves_str: str, title: str) -> float:
    """Small recency tie-breaker favoring 2024+ advisories over older CVEs."""
    max_year = 0
    for text in (cves_str, title):
        if not text:
            continue
        for m in _CVE_YEAR_RE.finditer(text):
            yr = int(m.group(1))
            if yr > max_year:
                max_year = yr
    if max_year >= 2025:
        return 0.03
    if max_year == 2024:
        return 0.02
    return 0.0


def classify_query_intent(query: str, focus: Optional[str] = None) -> str:
    """Deterministically classify offensive query intent in <0.1 ms."""
    f = (focus or "").strip().lower()
    if f in VALID_FOCUSES:
        return f
    if extract_cves(query) or extract_ghsa_ids(query) or extract_osv_ids(query):
        return "cve"
    low = query.lower()
    scores: dict[str, int] = {}
    for intent, pats in _INTENT_PATTERNS.items():
        hits = sum(1 for pat in pats if pat.search(low))
        if hits:
            scores[intent] = hits
    if _VERSION_RE.search(query) and "exploit" not in scores:
        scores["exploit"] = 1
    if not scores:
        return "tactical"
    # Prefer specific domain intents cleanly on ties.
    priority = ("mobile", "bounty", "whitebox", "cloud", "ad", "bypass", "exploit")
    return max(scores.keys(), key=lambda k: (scores[k], -priority.index(k)))


# Deep tactical playbooks, real bug-bounty writeups, and concrete PoC walkthroughs
# get a gentle boost on unfiltered technique queries so generic CVE catalog stubs
# never drown out actionable methodologies and anti-duplicate attack chains.
def _excerpt_max_chars() -> int:
    raw = os.environ.get("SECRAG_EXCERPT_CHARS", "").strip()
    try:
        v = int(raw) if raw else 650
    except ValueError:
        v = 650
    return max(300, min(v, 1500))


TACTICAL_SOURCES = {
    "artex-playbooks",
    "bughunter-playbooks",
    "portswigger-research",
    "assetnote-research",
    "oauth-auth",
    "api-security",
    "portswigger-labs",
    "web-research",
    "mobile-security",
    "hackerone-disclosed",
    "hacktricks",
    "hacktricks-cloud",
    "the-hacker-recipes",
    "hacking-the-cloud",
    "payloads",
    "bounty-methodology",
    "bugbounty-writeups",
    "owasp",
    "privesc-bins",
    "vulhub-pocs",
    "metasploit-docs",
    "semgrep-rules",
}

# Raw CVE/link catalog stubs shine in kb_lookup_cve or explicit CVE queries,
# but should be capped on unfiltered technique/methodology searches.
CVE_STUB_SOURCES = {
    "cvelist-v5",
    "trickest-cve",
    "poc-in-github",
}


class HybridRetriever:
    """Combines BM25, dense HNSW vectors, RRF fusion, and cross-encoder reranking."""

    def __init__(
        self,
        store: KnowledgeStore,
        embedder: Optional[LocalEmbedder] = None,
        reranker: Optional[LocalReranker] = None,
    ):
        self.store = store
        self.embedder = embedder or LocalEmbedder()
        self.reranker = reranker or LocalReranker()
        self._cache_lock = threading.Lock()
        self._cache_sig: Optional[CacheSignature] = None
        self._cache: OrderedDict[tuple, dict] = OrderedDict()
        self._io_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="secrag-lane")

    def search(
        self,
        query: str,
        *,
        category: Optional[str] = None,
        source: Optional[str] = None,
        focus: Optional[str] = None,
        top_k: int = 5,
        use_reranker: bool = True,
        max_per_doc: int = 2,
    ) -> dict:
        t0 = time.perf_counter()
        q = (query or "").strip()
        if not q or not any(ch.isalnum() for ch in q):
            return {"query": q, "results": [], "latency_ms": 0, "mode": "empty", "intent": "empty"}

        top_k = max(1, min(int(top_k or 5), 12))
        cat = category.strip().lower() if category and category.strip() else None
        src = source.strip().lower() if source and source.strip() else None
        foc = focus.strip().lower() if focus and focus.strip() else None
        if foc not in VALID_FOCUSES:
            foc = None

        excerpt_cap = _excerpt_max_chars()
        cache_key = (q.lower(), cat, src, foc, top_k, bool(use_reranker and self.reranker.enabled), max_per_doc, excerpt_cap)
        sig = self.store.cache_signature()
        with self._cache_lock:
            if self._cache_sig != sig:
                self._cache.clear()
                self._cache_sig = sig
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._cache.move_to_end(cache_key)
                out = dict(cached)
                out["results"] = list(cached["results"])
                out["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
                out["cached"] = True
                return out

        q_cves = set(extract_cves(q))
        q_ghsas = set(extract_ghsa_ids(q))
        q_osvs = set(extract_osv_ids(q))
        q_mitre = set(extract_mitre_ids(q))
        intent = classify_query_intent(q, focus=foc)
        is_advisory_query = bool(q_cves or q_ghsas or q_osvs or intent == "cve")
        # On unfiltered technique/bug-bounty queries (no explicit category/source and no
        # CVE/GHSA ID), run dual-lane retrieval: primary non-CVE tactical lane + secondary
        # CVE/advisory lane so massive CVE catalogs (~50% of chunks) never drown out deep
        # playbooks, PortSwigger labs, and disclosed HackerOne writeups.
        use_tactical_dual_lane = (cat is None and src is None and not is_advisory_query)

        # Stage 1a (FTS5 BM25) + Stage 1b (Dense Vector HNSW) in parallel
        def _run_fts() -> tuple[list[tuple[int, float]], list[tuple[int, float]]]:
            if use_tactical_dual_lane:
                return (
                    self.store.fts_search(q, exclude_categories=("cve",), limit=35),
                    self.store.fts_search(q, category="cve", limit=10),
                )
            return self.store.fts_search(q, category=cat, source=src, limit=40), []

        def _run_vec() -> tuple[list[tuple[int, float]], list[tuple[int, float]], bool]:
            try:
                if self.store.get_readonly_vector_index() is None:
                    return [], [], False
                q_vec = self.embedder.embed_query(q)
                if use_tactical_dual_lane:
                    return (
                        self.store.vector_search(q_vec, exclude_categories=("cve",), limit=35),
                        self.store.vector_search(q_vec, category="cve", limit=10),
                        False,
                    )
                return self.store.vector_search(q_vec, category=cat, source=src, limit=40), [], False
            except Exception:
                return [], [], True

        if self.store.read_only:
            vec_future = self._io_pool.submit(_run_vec)
            fts_hits, fts_cve_hits = _run_fts()
            vec_hits, vec_cve_hits, degraded = vec_future.result()
        else:
            fts_hits, fts_cve_hits = _run_fts()
            vec_hits, vec_cve_hits, degraded = _run_vec()

        # Stage 1c: If the query names an explicit CVE, GHSA, or OSV ID, inject top advisory chunks
        # directly so kb_search surfaces KEV/Vulhub/GHSA/Nuclei/Metasploit/H1 immediately.
        cve_direct_ids: list[int] = []
        if (q_cves or q_ghsas or q_osvs) and src is None:
            advisory_ids = sorted(q_cves)[:2] + sorted(q_ghsas)[:2] + sorted(q_osvs)[:2]
            sec_pairs: list[tuple[Optional[int], int]] = []
            for adv_id in advisory_ids:
                try:
                    lk = self.store.lookup_cve(adv_id, limit=6, category=cat)
                    for m in lk.get("matches") or []:
                        if cat and (m.get("category") or "").strip().lower() != cat:
                            continue
                        sec_id = m.get("section_id")
                        if sec_id:
                            sec_pairs.append((m.get("doc_id"), int(sec_id)))
                except Exception:
                    pass
            if sec_pairs:
                cve_direct_ids = self.store.get_first_chunk_ids_for_sections(sec_pairs)

        # Stage 2: Reciprocal Rank Fusion (RRF)
        rrf_scores: dict[int, float] = {}
        for rank, cid in enumerate(cve_direct_ids, start=1):
            rrf_scores[cid] = rrf_scores.get(cid, 0.0) + 1.5 / (RRF_K + rank)
        for rank, (cid, _) in enumerate(fts_hits, start=1):
            rrf_scores[cid] = rrf_scores.get(cid, 0.0) + 1.0 / (RRF_K + rank)
        for rank, (cid, _) in enumerate(vec_hits, start=1):
            rrf_scores[cid] = rrf_scores.get(cid, 0.0) + 1.0 / (RRF_K + rank)
        cve_lane_weight = 0.85 if intent in ("whitebox", "exploit") else 0.70
        for rank, (cid, _) in enumerate(fts_cve_hits, start=1):
            rrf_scores[cid] = rrf_scores.get(cid, 0.0) + cve_lane_weight / (RRF_K + rank)
        for rank, (cid, _) in enumerate(vec_cve_hits, start=1):
            rrf_scores[cid] = rrf_scores.get(cid, 0.0) + cve_lane_weight / (RRF_K + rank)

        has_vec_hits = bool(vec_hits or vec_cve_hits)
        if not rrf_scores:
            return {
                "query": q,
                "category": cat,
                "source": src,
                "intent": intent,
                "results": [],
                "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                "mode": "hybrid" if has_vec_hits else "fts5",
            }

        # Pull adaptive fused candidates (14 for default top_k=5 in dual-lane, up to 20)
        # so high-value writeups across 4 RRF lanes reach the cross-encoder without pushing
        # warm p95 latency past ~1.1s. Pre-diversify before slicing rerank_k.
        if use_tactical_dual_lane:
            rerank_k = min(20, max(14, top_k * 3))
        else:
            rerank_k = min(16, max(12, top_k * 2))
        sorted_ids = [
            cid for cid, _ in sorted(rrf_scores.items(), key=lambda kv: kv[1], reverse=True)
        ]
        chunk_meta = self.store.get_chunk_meta_by_ids(sorted_ids)
        intent_boosts = INTENT_SOURCE_BOOSTS.get(intent, {})

        # Pre-sort RRF pool gently by intent affinity before slicing rerank_k
        if intent_boosts and src is None:
            sorted_ids.sort(
                key=lambda cid: rrf_scores[cid] * (1.0 + intent_boosts.get(chunk_meta[cid].source, 0.0) * 2.0)
                if cid in chunk_meta
                else rrf_scores[cid],
                reverse=True,
            )

        selected_ids: list[int] = []
        pre_per_doc: dict[int, int] = {}
        pre_per_src: dict[str, int] = {}
        pre_seen_sections: set[int] = set()
        pre_cve_stubs = 0
        max_pre_cve_stubs = 2 if use_tactical_dual_lane else rerank_k
        max_pre_per_src = 4 if (src is None and top_k <= 6) else rerank_k
        deferred_overflow: list = []

        for cid in sorted_ids:
            ch = chunk_meta.get(cid)
            if ch is None:
                continue
            if ch.section_id in pre_seen_sections:
                continue
            if pre_per_doc.get(ch.doc_id, 0) >= max_per_doc:
                continue
            if use_tactical_dual_lane and ch.source in CVE_STUB_SOURCES:
                if pre_cve_stubs >= max_pre_cve_stubs:
                    continue
                pre_cve_stubs += 1
            if pre_per_src.get(ch.source, 0) >= max_pre_per_src:
                deferred_overflow.append(ch)
                continue
            pre_seen_sections.add(ch.section_id)
            pre_per_doc[ch.doc_id] = pre_per_doc.get(ch.doc_id, 0) + 1
            pre_per_src[ch.source] = pre_per_src.get(ch.source, 0) + 1
            selected_ids.append(cid)
            if len(selected_ids) >= rerank_k:
                break
        if len(selected_ids) < rerank_k and deferred_overflow:
            for ch in deferred_overflow:
                if ch.section_id in pre_seen_sections or pre_per_doc.get(ch.doc_id, 0) >= max_per_doc:
                    continue
                pre_seen_sections.add(ch.section_id)
                pre_per_doc[ch.doc_id] = pre_per_doc.get(ch.doc_id, 0) + 1
                selected_ids.append(ch.chunk_id)
                if len(selected_ids) >= rerank_k:
                    break

        chunks = self.store.get_chunks_by_ids(selected_ids)
        candidates = [chunks[cid] for cid in selected_ids if cid in chunks]

        # Stage 3: Cross-Encoder Reranking (multilingual PT-BR + EN)
        reranked = False
        apply_recency = intent in ("cve", "exploit", "bounty", "whitebox")
        scores: list[float]
        raw_sigs: Optional[list[float]] = None
        if use_reranker and self.reranker.enabled and (
            len(candidates) > 1
            or (len(candidates) == 1 and not fts_hits and not fts_cve_hits and not cve_direct_ids)
        ):
            passages = [f"{c.breadcrumb}\n{c.content}" for c in candidates]
            try:
                ce_scores = self.reranker.score(q, passages)
            except Exception:
                ce_scores = None
                degraded = True
            if ce_scores is not None and len(ce_scores) == len(candidates):
                # Normalize raw logits via sigmoid and add intent-aware signal boosts
                scores = []
                raw_sigs = []
                for c, s in zip(candidates, ce_scores):
                    if not math.isfinite(s):
                        s = -20.0
                    raw_sig = 1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, s))))
                    raw_sigs.append(raw_sig)
                    norm_s = raw_sig
                    if q_cves and any(cve in c.cves for cve in q_cves):
                        norm_s += 0.15
                    if q_ghsas or q_osvs:
                        hdr = f"{c.title} {c.breadcrumb}".upper()
                        if any(g in hdr for g in q_ghsas) or any(o in hdr for o in q_osvs):
                            norm_s += 0.15
                    if q_mitre and any(mid in c.tags or mid in c.breadcrumb for mid in q_mitre):
                        norm_s += 0.10
                    if src is None and c.source in intent_boosts:
                        norm_s += intent_boosts[c.source]
                    elif use_tactical_dual_lane:
                        if c.source in TACTICAL_SOURCES:
                            norm_s += 0.05
                    if intent == "mobile" and c.category == "mobile":
                        norm_s += 0.06
                    if apply_recency:
                        norm_s += _cve_recency_boost(c.cves, c.title)
                    if use_tactical_dual_lane and c.source in CVE_STUB_SOURCES:
                        norm_s -= 0.08
                    scores.append(norm_s)
                reranked = True
            else:
                if not getattr(self.reranker, "_failed", False):
                    degraded = True
                scores = [rrf_scores[c.chunk_id] for c in candidates]
        else:
            scores = []
            for c in candidates:
                sc = rrf_scores[c.chunk_id]
                if q_cves and any(cve in c.cves for cve in q_cves):
                    sc += 0.02
                if q_ghsas or q_osvs:
                    hdr = f"{c.title} {c.breadcrumb}".upper()
                    if any(g in hdr for g in q_ghsas) or any(o in hdr for o in q_osvs):
                        sc += 0.02
                if q_mitre and any(mid in c.tags or mid in c.breadcrumb for mid in q_mitre):
                    sc += 0.01
                if src is None and c.source in intent_boosts:
                    sc *= 1.0 + intent_boosts[c.source] * 2.5
                elif use_tactical_dual_lane and c.source in TACTICAL_SOURCES:
                    sc *= 1.15
                if intent == "mobile" and c.category == "mobile":
                    sc *= 1.15
                if apply_recency:
                    sc += _cve_recency_boost(c.cves, c.title) * 0.15
                if use_tactical_dual_lane and c.source in CVE_STUB_SOURCES:
                    sc *= 0.65
                scores.append(sc)

        # Drop pure-vector low-confidence noise when lexical FTS5 and direct CVE lookup
        # found zero hits and raw cross-encoder sigmoid (before source boosts) is below floor.
        if reranked and raw_sigs is not None and not fts_hits and not fts_cve_hits and not cve_direct_ids:
            ranked_pairs = sorted(
                ((c, sc) for c, sc, rs in zip(candidates, scores, raw_sigs) if rs >= 0.10),
                key=lambda x: x[1],
                reverse=True,
            )
        else:
            ranked_pairs = sorted(zip(candidates, scores), key=lambda x: x[1], reverse=True)

        # Diversify: prefer 1 chunk per distinct document on the primary pass (overflowing
        # up to max_per_doc only when fewer than top_k distinct docs exist), no duplicate
        # sections, cross-source diversity (max 2 per source on unfiltered queries), and
        # at most 1 raw CVE catalog stub on non-CVE searches.
        results = []
        per_doc: dict[int, int] = {}
        per_source: dict[str, int] = {}
        seen_sections: set[int] = set()
        cve_stub_count = 0
        primary_per_doc = 1 if (src is None and top_k <= 8 and max_per_doc > 1) else max_per_doc
        max_per_source = 2 if (src is None and top_k >= 4) else top_k
        overflow_pairs: list[tuple] = []

        def _append_hit(ch, sc):
            excerpt = ch.content
            if len(excerpt) > excerpt_cap:
                excerpt = excerpt[:excerpt_cap].rstrip() + "\n... [truncated; call kb_read_section for full section]"
            results.append(
                {
                    "doc_id": ch.doc_id,
                    "section_id": ch.section_id,
                    "chunk_id": ch.chunk_id,
                    "source": ch.source,
                    "category": ch.category,
                    "title": ch.title,
                    "breadcrumb": ch.breadcrumb,
                    "cves": ch.cves.split() if ch.cves else [],
                    "tags": [t for t in ch.tags.split() if t][:6],
                    "score": round(float(sc), 4),
                    "excerpt": excerpt,
                }
            )

        for ch, sc in ranked_pairs:
            if ch.section_id in seen_sections:
                continue
            if per_doc.get(ch.doc_id, 0) >= max_per_doc:
                continue
            if use_tactical_dual_lane and ch.source in CVE_STUB_SOURCES and cve_stub_count >= 1:
                continue
            if per_doc.get(ch.doc_id, 0) >= primary_per_doc or per_source.get(ch.source, 0) >= max_per_source:
                overflow_pairs.append((ch, sc))
                continue
            seen_sections.add(ch.section_id)
            per_doc[ch.doc_id] = per_doc.get(ch.doc_id, 0) + 1
            per_source[ch.source] = per_source.get(ch.source, 0) + 1
            if ch.source in CVE_STUB_SOURCES:
                cve_stub_count += 1
            _append_hit(ch, sc)
            if len(results) >= top_k:
                break

        if len(results) < top_k and overflow_pairs:
            for ch, sc in overflow_pairs:
                if ch.section_id in seen_sections or per_doc.get(ch.doc_id, 0) >= max_per_doc:
                    continue
                seen_sections.add(ch.section_id)
                per_doc[ch.doc_id] = per_doc.get(ch.doc_id, 0) + 1
                _append_hit(ch, sc)
                if len(results) >= top_k:
                    break

        mode = "hybrid+rerank" if (has_vec_hits and reranked) else (
            "hybrid" if has_vec_hits else ("fts5+rerank" if reranked else "fts5")
        )
        payload = {
            "query": q,
            "category": cat,
            "source": src,
            "intent": intent,
            "mode": mode,
            "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
            "results": results,
        }
        if not degraded:
            with self._cache_lock:
                if self._cache_sig == sig:
                    self._cache[cache_key] = payload
                    self._cache.move_to_end(cache_key)
                    while len(self._cache) > SEARCH_CACHE_MAX:
                        self._cache.popitem(last=False)
        return payload
