"""MCP Server exposing ArtexV2's local Cybersecurity Knowledge Base (secrag)."""

from __future__ import annotations

import argparse
import difflib
import os
import sys
import threading
from typing import Annotated, Literal, Optional

from mcp.types import ToolAnnotations
from pydantic import Field

try:
    from mcp.server.mcpserver import MCPServer as _MCPServer
except ImportError:
    from mcp.server.fastmcp import FastMCP as _MCPServer  # type: ignore

from .embeddings import LocalEmbedder, LocalReranker
from .retriever import VALID_CATEGORIES, VALID_FOCUSES, HybridRetriever
from .storage import KnowledgeStore, resolve_data_dir

READONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

mcp = _MCPServer(
    "secrag",
    instructions=(
        "Local offline security reference library indexing OWASP standards (WSTG/MASTG/API/ASVS/LLM/CheatSheets), "
        "public vulnerability disclosures, web/mobile security research, CVE/GHSA/CISA KEV advisories, static-analysis "
        "rules (Semgrep, Sigma), and technical checklists. Use kb_search with concise English technical keywords, "
        "kb_read_section for full sections, kb_lookup_cve for exact CVE/GHSA records, and kb_check_package for "
        "deterministic version-range matching."
    ),
)

# RLock is required because _get_retriever() calls _get_store() while holding _init_lock.
_init_lock = threading.RLock()
_retriever: Optional[HybridRetriever] = None
_store: Optional[KnowledgeStore] = None


def _get_store() -> KnowledgeStore:
    global _store
    if _store is not None:
        return _store
    with _init_lock:
        if _store is None:
            db_file = resolve_data_dir() / "kb.sqlite"
            if not db_file.exists():
                # Bootstrap empty schema once, then close and reopen strictly read-only
                # so every anyio worker thread uses its own TLS SQLite connection cleanly.
                init_store = KnowledgeStore(read_only=False)
                init_store.close()
            _store = KnowledgeStore(read_only=True)
    return _store


def _get_retriever() -> HybridRetriever:
    global _retriever
    if _retriever is not None:
        return _retriever
    with _init_lock:
        if _retriever is None:
            _retriever = HybridRetriever(
                store=_get_store(),
                embedder=LocalEmbedder(),
                reranker=LocalReranker(),
            )
    return _retriever


def _start_background_warmup() -> None:
    """Pre-warm SQLite metadata cache, USearch mmap, and ONNX models in a daemon
    thread after MCP startup so the first agent kb_search hits warm caches (~330ms)
    instead of paying a ~3.3s cold start, without delaying initialize/tools/list."""
    if os.environ.get("SECRAG_DISABLE_WARMUP", "").strip().lower() in ("1", "true", "yes"):
        return
    db_file = resolve_data_dir() / "kb.sqlite"
    if not db_file.exists():
        return

    def _run() -> None:
        try:
            retr = _get_retriever()
            idx, sig = retr.store.get_readonly_vector_index_with_sig()
            if idx is not None:
                retr.store._get_meta_cache(sig)
            retr.embedder._ensure_fastembed()
            retr.reranker._ensure_loaded()
        except Exception:
            pass

    threading.Thread(target=_run, name="secrag-warmup", daemon=True).start()


VALID_SOURCES = {
    "hacktricks", "hacktricks-cloud", "payloads", "owasp", "privesc-bins",
    "mitre-attack", "atomic-red-team", "nuclei", "cisa-kev",
    "bugbounty-writeups", "poc-in-github", "sigma-rules", "exploitdb",
    "cvelist-v5", "primus-seed",
    # Phase 3 — Deep Anti-Duplicate Bug Bounty, Research, Mobile, PoC & Advisory Pack
    "hackerone-disclosed", "portswigger-labs", "bounty-methodology", "bughunter-playbooks",
    "web-research", "mobile-security", "artex-playbooks",
    "the-hacker-recipes", "hacking-the-cloud", "vulhub-pocs",
    "metasploit-docs", "trickest-cve", "ghsa-advisories", "semgrep-rules",
    # Phase 3B — Bounty Research, API/Auth & OSV
    "api-security", "oauth-auth", "assetnote-research",
    "portswigger-research", "osv-advisories",
}


CATEGORY_ALIASES = {
    "bounty": "writeups",
    "bugbounty": "writeups",
    "bug-bounty": "writeups",
    "hackerone": "writeups",
    "reports": "writeups",
    "whitebox": "detection",
    "code": "detection",
    "sast": "detection",
    "semgrep": "detection",
    "sigma": "detection",
    "k8s": "cloud",
    "kubernetes": "cloud",
    "aws": "cloud",
    "gcp": "cloud",
    "azure": "cloud",
    "container": "cloud",
    "active-directory": "ad",
    "kerberos": "ad",
    "adcs": "ad",
    "poc": "exploits",
    "pocs": "exploits",
    "exploit": "exploits",
    "metasploit": "exploits",
    "vulhub": "exploits",
    "cves": "cve",
    "advisory": "cve",
    "advisories": "cve",
    "ghsa": "cve",
    "osv": "cve",
    "package": "cve",
    "oauth": "api",
    "oidc": "api",
    "graphql": "api",
    "grpc": "api",
    "waf": "web",
    "bypass": "web",
    "http": "web",
    "llm": "web",
    "ai": "web",
    "ios": "mobile",
    "android": "mobile",
    "apk": "mobile",
    "ipa": "mobile",
    "deeplink": "mobile",
}


FocusLiteral = Literal[
    "",
    "bounty",
    "whitebox",
    "cloud",
    "ad",
    "mobile",
    "cve",
    "exploit",
    "bypass",
]

FOCUS_ALIASES = {
    "bugbounty": "bounty",
    "bug-bounty": "bounty",
    "bb": "bounty",
    "writeup": "bounty",
    "writeups": "bounty",
    "code": "whitebox",
    "sast": "whitebox",
    "audit": "whitebox",
    "source": "whitebox",
    "semgrep": "whitebox",
    "pentest": "exploit",
    "redteam": "exploit",
    "poc": "exploit",
    "pocs": "exploit",
    "rce": "exploit",
    "k8s": "cloud",
    "kubernetes": "cloud",
    "aws": "cloud",
    "gcp": "cloud",
    "azure": "cloud",
    "active-directory": "ad",
    "kerberos": "ad",
    "android": "mobile",
    "ios": "mobile",
    "waf": "bypass",
    "filter": "bypass",
    "cves": "cve",
    "advisory": "cve",
    "advisories": "cve",
    "all": "",
    "any": "",
    "general": "",
}


def _did_you_mean(value: str, valid: set[str] | frozenset[str]) -> str:
    matches = difflib.get_close_matches(value, sorted(valid), n=3, cutoff=0.45)
    if not matches:
        return ""
    return f" Did you mean: {', '.join(matches)}?"


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def kb_search(
    query: Annotated[
        str,
        Field(description="Concise English technical keywords (never target domains, IPs, or secrets)."),
    ],
    category: Annotated[
        str,
        Field(description="Optional category filter (web, api, cloud, ad, privesc, mobile, network, binary, cve, mitre, detection, exploits, writeups, threat-intel; common aliases accepted)."),
    ] = "",
    source: Annotated[
        str,
        Field(description="Optional source corpus filter (e.g. artex-playbooks, hackerone-disclosed, portswigger-labs, assetnote-research, oauth-auth, api-security, hacktricks, owasp, semgrep-rules, ghsa-advisories)."),
    ] = "",
    focus: Annotated[
        FocusLiteral | str,
        Field(description="Optional search intent focus (bounty, whitebox, cloud, ad, mobile, cve, exploit, bypass; common aliases accepted, auto-detected when omitted)."),
    ] = "",
    top_k: Annotated[
        int,
        Field(ge=1, le=8, description="Maximum number of results to return (1-8, default 5)."),
    ] = 5,
) -> str:
    """Hybrid search (BM25 + embeddings + reranker) over the local offline security library (~482k docs, zero network I/O).

    Prioritizes tactical playbooks, operator artex-playbooks, and disclosed writeups over raw CVE stubs unless a CVE/GHSA ID or focus="cve" is given.
    Use concise English technical terms only (never target names, hostnames, or secrets).
    Optional focus: bounty, whitebox, cloud, ad, mobile, cve, exploit, bypass (auto-detected if omitted).
    Optional category: web, api, cloud, ad, privesc, mobile, network, binary, cve, mitre, detection, exploits, writeups, threat-intel.
    Top sources: artex-playbooks, hackerone-disclosed, portswigger-labs, web-research, assetnote-research, oauth-auth, api-security, hacktricks, owasp, semgrep-rules, ghsa-advisories, hacking-the-cloud, mobile-security, the-hacker-recipes.
    Returns excerpts with doc_id/section_id; read the 1-2 best hits via kb_read_section.
    """
    cat = category.strip().lower()
    if cat in CATEGORY_ALIASES:
        cat = CATEGORY_ALIASES[cat]
    if cat and cat not in VALID_CATEGORIES:
        hint = _did_you_mean(cat, VALID_CATEGORIES)
        return (
            f"Invalid category '{category}'.{hint} Valid categories: "
            + ", ".join(sorted(VALID_CATEGORIES))
        )
    src = source.strip().lower()
    if src and src not in VALID_SOURCES:
        hint = _did_you_mean(src, VALID_SOURCES)
        return (
            f"Invalid source '{source}'.{hint} Valid sources: "
            + ", ".join(sorted(VALID_SOURCES))
        )
    foc = focus.strip().lower()
    if foc in FOCUS_ALIASES:
        foc = FOCUS_ALIASES[foc]
    if foc and foc not in VALID_FOCUSES:
        hint = _did_you_mean(foc, VALID_FOCUSES)
        return (
            f"Invalid focus '{focus}'.{hint} Valid focus values: "
            + ", ".join(sorted(VALID_FOCUSES))
        )

    res = _get_retriever().search(
        query=query,
        category=cat or None,
        source=src or None,
        focus=foc or None,
        top_k=max(1, min(int(top_k or 5), 8)),
    )
    hits = res.get("results") or []
    if not hits:
        return (
            f"No knowledge-base matches found for query={query!r}"
            + (f" category={cat!r}" if cat else "")
            + (f" source={source!r}" if source else "")
            + (f" focus={foc!r}" if foc else "")
            + ". Try broader English technical terms or remove filters."
        )

    intent_tag = f", intent={res['intent']}" if res.get("intent") else ""
    lines = [
        f"Found {len(hits)} match(es) [{res.get('mode')}{intent_tag}, {res.get('latency_ms')} ms] for: {query}"
    ]
    surfaced_cves: list[str] = []
    for h in hits:
        for c in (h.get("cves") or [])[:4]:
            if c not in surfaced_cves:
                surfaced_cves.append(c)
    cve_badges = _get_store().get_cve_badges(surfaced_cves[:16]) if surfaced_cves else {}

    def _fmt_cve(c: str) -> str:
        b = cve_badges.get(c.upper())
        if not b:
            return c
        notes: list[str] = []
        if b.get("is_kev"):
            notes.append("KEV")
        if b.get("epss") is not None:
            notes.append(f"EPSS {b['epss']*100:.0f}%")
        return f"{c} ({', '.join(notes)})" if notes else c

    for idx, h in enumerate(hits, start=1):
        cves_h = h.get("cves") or []
        cve_part = f" | CVEs: {', '.join(_fmt_cve(c) for c in cves_h[:4])}" if cves_h else ""
        tags_h = [t for t in (h.get("tags") or []) if t][:5]
        tag_part = f" | tags: {', '.join(tags_h)}" if tags_h else ""
        lines.append(
            f"\n### [{idx}] {h['breadcrumb']}\n"
            f"- ref: `doc_id={h['doc_id']}`, `section_id={h['section_id']}` | "
            f"source: `{h['source']}` | category: `{h['category']}` | score: {h['score']:.3f}{cve_part}{tag_part}\n\n"
            f"{h['excerpt']}"
        )
    if surfaced_cves and res.get("intent") != "cve":
        lines.append(
            f"\n> Next-step tip: call `kb_read_section(doc_id, section_id)` for the full reference section, "
            f"or `kb_lookup_cve({surfaced_cves[0]!r})` for indexed CVE advisory details."
        )
    return "\n".join(lines)


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def kb_read_section(
    doc_id: Annotated[int, Field(ge=1, description="Document ID returned by kb_search, kb_lookup_cve, or kb_check_package.")],
    section_id: Annotated[int, Field(ge=0, description="Section ID to read, or 0 for the full document overview and outline.")] = 0,
    offset: Annotated[int, Field(ge=0, description="Character offset for paginated continuation.")] = 0,
    max_chars: Annotated[int, Field(ge=500, le=6800, description="Maximum characters to return per page (500-6800, default 4000).")] = 4000,
) -> str:
    """Read a section returned by kb_search, kb_lookup_cve, or kb_check_package (paginated).

    Pass doc_id + section_id for section text; pass section_id=0 for document overview + outline.
    For truncated sections, pass offset from the note and optional max_chars (500-6800, default 4000).
    """
    sec_arg = int(section_id) if section_id and int(section_id) > 0 else None
    data = _get_store().read_section(int(doc_id), section_id=sec_arg, max_chars=max_chars, offset=offset)
    if data is None:
        return f"Document/section not found (doc_id={doc_id}, section_id={section_id})."

    lines = [
        f"# {data['title']}",
        f"- source: `{data['source']}` | category: `{data['category']}` | path: `{data['path']}`",
    ]
    if data.get("section_not_found") is not None:
        lines.append(
            f"- note: `section_id={data['section_not_found']}` was not found in `doc_id={data['doc_id']}`; "
            "showing document overview and available sections below."
        )
    if data.get("breadcrumb"):
        lines.append(f"- section: {data['breadcrumb']} (`section_id={data.get('section_id')}`)")
    if data.get("section_id") is not None and (data.get("total_sections") or 0) > 1:
        nav_parts = [f"section {data.get('section_pos', 1)}/{data['total_sections']}"]
        prev_sec = data.get("prev_section")
        next_sec = data.get("next_section")
        if prev_sec:
            nav_parts.append(f"prev: `section_id={prev_sec['section_id']}` ({prev_sec['heading']})")
        if next_sec:
            nav_parts.append(f"next: `section_id={next_sec['section_id']}` ({next_sec['heading']})")
        lines.append("- nav: " + " | ".join(nav_parts))
    if data.get("tags"):
        lines.append(f"- tags: {data['tags']}")
    if data.get("cves"):
        lines.append(f"- cves: {data['cves']}")
    if data.get("url"):
        lines.append(f"- url: {data['url']}")
    lines.append("")
    if data.get("eof"):
        lines.append(
            f"[Note: offset {data['offset']} is at or past end of content ({data['total_chars']} chars).]"
        )
    else:
        lines.append(data["content"])
        if data.get("next_offset") is not None:
            sec_out = data.get("section_id") or 0
            lines.append(
                f"\n[Note: showing chars {data['offset']}-{data['next_offset']} of {data['total_chars']}; "
                f"call kb_read_section(doc_id={data['doc_id']}, section_id={sec_out}, offset={data['next_offset']}) to continue.]"
            )

    outline = data.get("outline") or []
    if len(outline) > 1 and (data.get("section_id") is None or data.get("section_not_found") is not None):
        total_secs = int(data.get("total_sections") or len(outline))
        trunc_note = f" (showing first {min(len(outline), 25)} of {total_secs})" if total_secs > 25 else ""
        lines.append(f"\n## Document Sections Outline{trunc_note}")
        for s in outline[:25]:
            lines.append(f"- `section_id={s['section_id']}`: {s['heading']} ({s['chars']} chars)")
    return "\n".join(lines)


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def kb_lookup_cve(
    cve_id: Annotated[str, Field(description="Exact CVE, GHSA, or OSV identifier (e.g. 'CVE-2024-3094', 'GHSA-7r7x-4c4q-c4qf', 'PYSEC-2021-435', 'OSV-2021-1809').")],
    limit: Annotated[int, Field(ge=1, le=12, description="Maximum number of indexed records to show across diverse sources (1-12, default 6).")] = 6,
) -> str:
    """Exact lookup for a CVE, GHSA, or OSV ID (e.g. 'CVE-2024-3094', 'GHSA-7r7x-4c4q-c4qf', 'PYSEC-2021-435') across CISA KEV, EPSS, GHSA, OSV, CVEListV5, linked advisories, affected packages, and writeups.

    Prefer kb_check_package when you have a library name + version instead of a CVE/GHSA/OSV ID.
    """
    if not cve_id or not cve_id.strip():
        return "Please provide a valid CVE, GHSA, or OSV identifier (e.g. 'CVE-2024-3094', 'GHSA-7r7x-4c4q-c4qf', or 'GO-2020-0001')."
    lim = max(1, min(int(limit or 6), 12))
    res = _get_store().lookup_cve(cve_id, limit=lim)
    matches = res.get("matches") or []
    if not matches:
        return f"No indexed records found for {res['cve_id']}. Try kb_search with the product/software name."

    kev_badge = "YES (Active Exploitation - CISA KEV)" if res["is_kev"] else "No"
    epss = res.get("epss")
    epss_str = (
        f" | EPSS: **{epss['score']*100:.1f}% ({epss['percentile']*100:.1f}th pct, {epss['date']})**"
        if epss
        else ""
    )
    total_indexed = int(res.get("total_indexed") or len(matches))
    lines = [
        f"# {res['cve_id']} Intelligence ({res['match_count']} record(s))",
        f"- CISA KEV: **{kev_badge}**{epss_str}",
    ]
    source_counts = res.get("source_counts") or {}
    if total_indexed > res["match_count"] and source_counts:
        src_summary = ", ".join(f"{src}({cnt})" for src, cnt in list(source_counts.items())[:8])
        lines.append(f"- Indexed records: **{total_indexed}** total ({src_summary})")
    linked_cves = res.get("linked_cves") or []
    if linked_cves:
        lines.append(f"- Linked CVEs: `{', '.join(linked_cves)}`")
    linked_advisories = res.get("linked_advisories") or []
    if linked_advisories:
        lines.append(f"- Linked advisories: `{', '.join(linked_advisories)}`")
    affected_pkgs = res.get("affected_packages") or []
    if affected_pkgs:
        pkg_strs = []
        for ap in affected_pkgs[:6]:
            eco = f"{ap['ecosystem']}:" if ap.get("ecosystem") else ""
            bounds = []
            if ap.get("introduced"):
                bounds.append(f">={ap['introduced']}")
            if ap.get("fixed"):
                bounds.append(f"fixed:{ap['fixed']}")
            elif ap.get("last_affected"):
                bounds.append(f"<={ap['last_affected']}")
            rng = " ".join(bounds) if bounds else "unspecified"
            pkg_strs.append(f"`{eco}{ap['package_name']}` ({rng})")
        extra_pkg = f" (+{len(affected_pkgs) - 6} more)" if len(affected_pkgs) > 6 else ""
        lines.append(f"- Affected packages: {', '.join(pkg_strs)}{extra_pkg}")
    for idx, m in enumerate(matches, start=1):
        sev = f" | severity: `{m['severity']}`" if m.get("severity") else ""
        url = f" | url: {m['url']}" if m.get("url") else ""
        lines.append(
            f"\n### [{idx}] [{m['source']}] {m['title']}\n"
            f"- ref: `doc_id={m['doc_id']}`, `section_id={m.get('section_id') or 0}` | source: `{m['source']}`{sev}{url}\n\n"
            f"{m['excerpt']}"
        )
    return "\n".join(lines)


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def kb_check_package(
    package: Annotated[str, Field(description="Package/library name (e.g. 'next-auth', 'dompurify', 'elementor', 'wordpress').")],
    version: Annotated[str, Field(description="Concrete installed version string (e.g. '4.20.0', '1.1.1k', '1:2.3.4').")],
    ecosystem: Annotated[str, Field(description="Optional ecosystem (npm, pypi, go, maven, packagist, rubygems, nuget, crates.io, hex, pub, swift, cocoapods, wordpress, cpan; omit if uncertain).")] = "",
    limit: Annotated[int, Field(ge=1, le=30, description="Maximum vulnerable advisories to display (1-30, default 15).")] = 15,
) -> str:
    """Deterministic SemVer/range check against indexed GHSA, OSV, and CVE package advisories (with CISA KEV, EPSS, and PoC/exploit availability).

    Call first whenever you identify a concrete library and version (e.g. package="next-auth", version="4.20.0", ecosystem="npm") to avoid false positives on patched versions.
    Optional ecosystem: npm, pypi, go, maven, packagist, rubygems, nuget, crates.io, hex, pub, swift, cocoapods, wordpress.
    """
    if not package or not package.strip():
        return "Please provide a package name (e.g. 'next-auth' or 'dompurify')."
    if not version or not version.strip():
        return "Please provide a concrete version string (e.g. '4.20.0' or '3.1.2')."
    lim = max(1, min(int(limit or 15), 30))
    res = _get_store().check_package(package, version, ecosystem=ecosystem or None, limit=lim)
    eco_label = f" ({res['ecosystem']})" if res["ecosystem"] else ""
    showing_note = (
        f" (showing top {len(res['vulnerable'])} of {res['vulnerable_count']})"
        if res["vulnerable_count"] > len(res["vulnerable"])
        else ""
    )
    lines = [
        f"# Package Advisory Check: `{res['package']}@{res['version']}`{eco_label}",
        f"- Vulnerable advisories: **{res['vulnerable_count']}**{showing_note} | Patched / not affected: **{res['patched_count']}** | Unparsed ranges: **{res['unparsed_count']}**",
    ]
    if not res["vulnerable"] and not res["unparsed"]:
        if res["patched_count"] > 0:
            lines.append("\nNo indexed advisories affect this version (all indexed ranges for this package are already patched or outside this version).")
        elif res.get("cna_hint"):
            lines.append("\nNo matches under that ecosystem filter, but indexed CVE `cna` product records exist for this package name. Re-call `kb_check_package` with `ecosystem=\"\"`.")
        else:
            lines.append("\nNo indexed package advisories found for this package name. Try `kb_search` with the product/framework name.")
        return "\n".join(lines)

    for idx, m in enumerate(res["vulnerable"], start=1):
        cve_part = f" ({m['cve_id']})" if m.get("cve_id") and m["cve_id"] != m["advisory_id"] else ""
        kev_part = " | **CISA KEV**" if m.get("is_kev") else ""
        epss_part = (
            f" | EPSS: {m['epss']*100:.1f}% (p{round((m.get('epss_percentile') or 0.0)*100)})"
            if m.get("epss") is not None
            else ""
        )
        sev_part = f" | severity: `{m['severity']}`" if m.get("severity") else ""
        rng_parts = []
        if m.get("introduced"):
            rng_parts.append(f">={m['introduced']}")
        if m.get("fixed"):
            rng_parts.append(f"fixed:{m['fixed']}")
        if m.get("last_affected"):
            rng_parts.append(f"<={m['last_affected']}")
        rng_str = ", ".join(rng_parts) if rng_parts else "unspecified"
        src_part = f" | source: `{m['source']}`" if m.get("source") else ""
        refs_part = f" | refs: {', '.join(m['actionable_refs'])}" if m.get("actionable_refs") else ""
        lines.append(
            f"\n### [{idx}] {m['advisory_id']}{cve_part} - `{m['ecosystem']}:{m['package_name']}`\n"
            f"- ref: `doc_id={m['doc_id']}`, `section_id={m.get('section_id') or 0}`{src_part} | range: `{rng_str}`{sev_part}{kev_part}{epss_part}{refs_part}\n"
            f"- {m['summary']}"
        )

    if res["unparsed"]:
        lines.append("\n## Unparsed / Indeterminate Ranges (manual check recommended)")
        for m in res["unparsed"]:
            cve_u = f" ({m['cve_id']})" if m.get("cve_id") and m["cve_id"] != m["advisory_id"] else ""
            sev_u = f" | severity: `{m['severity']}`" if m.get("severity") else ""
            kev_u = " | **CISA KEV**" if m.get("is_kev") else ""
            epss_u = f" | EPSS: {m['epss']*100:.1f}%" if m.get("epss") is not None else ""
            rng_u_parts = []
            if m.get("introduced"):
                rng_u_parts.append(f"intro={m['introduced']}")
            if m.get("fixed"):
                rng_u_parts.append(f"fixed={m['fixed']}")
            if m.get("last_affected"):
                rng_u_parts.append(f"last={m['last_affected']}")
            rng_u = f" | raw: `{', '.join(rng_u_parts)}`" if rng_u_parts else ""
            lines.append(
                f"- `{m['advisory_id']}`{cve_u} (`doc_id={m['doc_id']}`, `section_id={m.get('section_id') or 0}`{sev_u}{kev_u}{epss_u}{rng_u}): {m['summary']}"
            )
    if res["vulnerable"]:
        lines.append(
            "\n> Next-step tip: call `kb_read_section(doc_id, section_id)` or `kb_lookup_cve(advisory_id)` for full advisory details."
        )
    return "\n".join(lines)


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def kb_stats() -> str:
    """Inspect loaded knowledge-base sources, document/chunk/vector counts, runtime readiness, and available categories."""
    st = _get_store().stats()
    embedder_ready = False
    reranker_ready = False
    if _retriever is not None:
        embedder_ready = getattr(_retriever.embedder, "_model", None) is not None
        reranker_ready = getattr(_retriever.reranker, "_model", None) is not None
    retrieval_mode = "hybrid" if st.get("vector_index_entries", 0) > 0 else "fts_only"
    lines = [
        "# ArtexV2 Cybersecurity Knowledge Base Status",
        f"- Data dir: `{st['data_dir']}`",
        f"- Retrieval mode: **{retrieval_mode}** | Embedder warm: **{'yes' if embedder_ready else 'lazy'}** | Reranker warm: **{'yes' if reranker_ready else 'lazy'}**",
        f"- Documents: **{st['documents']:,}** | Sections: **{st['sections']:,}** | Chunks: **{st['chunks']:,}**",
        f"- Embedded vectors: **{st['embedded_chunks']:,}** (USearch HNSW entries: **{st['vector_index_entries']:,}**) | Lexical-only chunks: **{st.get('lexical_only_chunks', 0):,}**",
        f"- Unique CVEs indexed: **{st['unique_cves']:,}** | Package advisory ranges: **{st.get('advisory_packages', 0):,}**",
        f"- Disk size: SQLite `{st['sqlite_mb']} MB` + USearch `{st['usearch_mb']} MB`",
        "",
        "## Categories",
    ]
    for c in st["categories"]:
        lines.append(f"- `{c['category']}`: {c['documents']:,} docs")
    lines.append("\n## Sources")
    for s in st["sources"]:
        err = f" (error: {s['error']})" if s.get("error") else ""
        lines.append(
            f"- `[phase {s['phase']}] {s['source']}`: **{s['status']}** — "
            f"{s['documents']:,} docs, {s['chunks']:,} chunks{err}"
        )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="ArtexV2 Cybersecurity RAG MCP Server")
    parser.add_argument("--data-dir", default=None, help="Path to secrag data directory")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP transport (default: stdio)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP host (when transport=streamable-http)")
    parser.add_argument("--port", type=int, default=8090, help="HTTP port (when transport=streamable-http)")
    args = parser.parse_args()

    if args.data_dir:
        os.environ["SECRAG_DATA_DIR"] = args.data_dir

    _start_background_warmup()

    if args.transport == "streamable-http":
        if hasattr(mcp, "settings") and hasattr(mcp.settings, "host"):
            mcp.settings.host = args.host
            mcp.settings.port = args.port
            mcp.run(transport="streamable-http")
        else:
            mcp.run(transport="streamable-http", host=args.host, port=args.port)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
