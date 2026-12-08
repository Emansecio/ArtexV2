"""Two-phase resumable ingestion pipeline for ArtexV2's Cybersecurity Knowledge Base."""

from __future__ import annotations

import argparse
import contextlib
import csv
import datetime
import fcntl
import gzip
import html as _html
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable, Optional

import httpx
import numpy as np
import yaml

from .chunker import (
    _split_section_to_chunks,
    chunk_markdown,
    infer_category_from_path,
    is_link_farm,
    is_non_english_text,
    parse_atomic_yaml,
    parse_cve_v5_json,
    parse_ghsa_json,
    parse_hackerone_report_md,
    parse_mitre_stix,
    parse_nuclei_yaml,
    parse_osv_json,
    parse_poc_in_github_json,
    parse_semgrep_yaml,
    parse_sigma_yaml,
    parse_trickest_cve_md,
    strip_frontmatter,
)
from .embeddings import LocalEmbedder
from .playbooks import PlaybookValidationError, delete_playbook, ingest_playbook_file, list_playbooks
from .storage import KnowledgeStore, extract_cves, extract_mitre_ids, resolve_data_dir, sha256_text

PARSER_VERSION = "v2"


def versioned_hash(raw: str) -> str:
    """Compute content hash salted with PARSER_VERSION so parser upgrades reprocess docs."""
    return sha256_text(f"secrag:{PARSER_VERSION}\n{raw}")


SKIP_DIR_NAMES = {
    ".git", ".github", "node_modules", "images", "img", "assets",
    "__pycache__", ".gitbook", "static", "media", "videos", "pdfs",
    "translations", "translation", "i18n", "locales", "locale",
    "zh", "zh-cn", "zh-tw", "ja", "ko", "es", "fr", "de",
    "pt", "pt-br", "ru", "ar", "tr", "it", "pl", "vi", "id", "hi",
}

SKIP_MD_NAMES = {
    "summary.md", "contributing.md", "license.md", "code_of_conduct.md",
    "changelog.md", "security.md",
}


_LOG_TO_STDERR = False


def log(msg: str) -> None:
    print(f"[secrag-ingest] {msg}", file=(sys.stderr if _LOG_TO_STDERR else sys.stdout), flush=True)


class _IngestLockBusyError(RuntimeError):
    """Raised when .ingest.lock cannot be acquired within --lock-timeout."""


@contextlib.contextmanager
def _ingest_file_lock(data_dir: Path, timeout_sec: float = 0.0):
    """Acquire an inter-process advisory file lock around mutating KB operations."""
    data_dir.mkdir(parents=True, exist_ok=True)
    lock_path = data_dir / ".ingest.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    acquired = False
    try:
        if timeout_sec > 0:
            deadline = time.monotonic() + timeout_sec
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise _IngestLockBusyError(
                            "KB indexer is currently busy with another ingest job"
                        )
                    time.sleep(0.1)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX)
            acquired = True
        yield
    finally:
        try:
            if acquired:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _git_sync(url: str, dest: Path, sparse_paths: Optional[list[str]] = None) -> str:
    """Shallow-clone or fast-forward pull a git repository. Returns short HEAD sha."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    if (dest / ".git").exists():
        if sparse_paths:
            subprocess.run(
                ["git", "-C", str(dest), "sparse-checkout", "set", *sparse_paths],
                check=False,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
        subprocess.run(
            ["git", "-C", str(dest), "pull", "--ff-only", "--quiet"],
            check=False,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if sparse_paths:
            subprocess.run(
                ["git", "clone", "--depth", "1", "--filter=blob:none", "--sparse", url, str(dest)],
                check=True,
                env=env,
            )
            subprocess.run(
                ["git", "-C", str(dest), "sparse-checkout", "set", *sparse_paths],
                check=True,
                env=env,
            )
        else:
            subprocess.run(
                ["git", "clone", "--depth", "1", url, str(dest)],
                check=True,
                env=env,
            )
    rev = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return rev.stdout.strip()


def _iter_files(root: Path, exts: set[str], max_bytes: int = 512_000):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIR_NAMES and not d.startswith(".")]
        for fn in filenames:
            low = fn.lower()
            if not any(low.endswith(ext) for ext in exts):
                continue
            p = Path(dirpath) / fn
            try:
                sz = p.stat().st_size
                if sz < 40 or sz > max_bytes:
                    continue
            except OSError:
                continue
            yield p


def _ingest_markdown_tree(
    store: KnowledgeStore,
    *,
    source: str,
    root: Path,
    root_label: str,
    url_base: str = "",
    prefix_rel: str = "",
    category_override: Optional[str] = None,
    extra_tags: Optional[list[str]] = None,
    skip_link_farms: bool = False,
    seen_rel_paths: Optional[set[str]] = None,
) -> int:
    added = 0
    batch_dirty = 0
    for path in _iter_files(root, {".md", ".markdown"}):
        if path.name.lower() in SKIP_MD_NAMES:
            continue
        rel = str(path.relative_to(root))
        rel_key = f"{prefix_rel}/{rel}" if prefix_rel else rel
        try:
            raw = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if len(raw.strip()) < 60:
            continue

        meta, body = strip_frontmatter(raw)
        if is_non_english_text(body):
            continue
        link_farm = is_link_farm(body)
        if link_farm and skip_link_farms:
            continue

        c_hash = versioned_hash(raw)
        if store.document_unchanged(source, rel_key, c_hash):
            if seen_rel_paths is not None:
                seen_rel_paths.add(rel_key)
            continue

        stem_title = path.stem.replace("-", " ").replace("_", " ").strip()
        if stem_title.lower() == "readme" and path.parent != root:
            stem_title = path.parent.name.replace("-", " ").replace("_", " ").strip()
        title = str(meta.get("title") or stem_title or rel).strip()[:200]

        parent_parts = [p.replace("-", " ").replace("_", " ") for p in Path(rel).parent.parts if p not in (".", "src", "docs", "document", "cheatsheets")]
        bc_parts = [root_label, *parent_parts[-3:], title]
        root_bc = " > ".join(dict.fromkeys(p for p in bc_parts if p))

        sections = chunk_markdown(raw, doc_title=title, root_breadcrumb=root_bc, min_body_chars=60)
        if not sections:
            continue
        if seen_rel_paths is not None:
            seen_rel_paths.add(rel_key)

        cat = category_override or infer_category_from_path(source, rel_key)
        cves = extract_cves(raw)
        mitre = extract_mitre_ids(raw)
        tags = list(dict.fromkeys([source, cat, *(extra_tags or []), *mitre]))
        url = f"{url_base.rstrip('/')}/{rel}" if url_base else ""

        store.upsert_document(
            source=source,
            category=cat,
            rel_path=rel_key,
            title=title,
            url=url,
            tags=tags,
            cves=cves,
            full_text=body[:120_000],
            sections_with_chunks=sections,
            content_hash=c_hash,
            embed_chunks=(not link_farm),
        )
        added += 1
        batch_dirty += 1
        if batch_dirty >= 200:
            store.conn.commit()
            batch_dirty = 0
    if batch_dirty:
        store.conn.commit()
    return added


# ---- Phase 1 Ingesters ----

def ingest_hacktricks(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "hacktricks"
    rev = _git_sync("https://github.com/hacktricks-wiki/hacktricks.git", dest)
    seen: set[str] = set()
    n = _ingest_markdown_tree(
        store,
        source="hacktricks",
        root=dest,
        root_label="HackTricks",
        url_base="https://github.com/hacktricks-wiki/hacktricks/blob/master",
        seen_rel_paths=seen,
    )
    pruned = store.prune_missing_source_docs("hacktricks", seen)
    log(f"hacktricks: indexed {n} new/updated docs, pruned {pruned} (rev {rev})")
    return rev


def ingest_hacktricks_cloud(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "hacktricks-cloud"
    rev = _git_sync("https://github.com/hacktricks-wiki/hacktricks-cloud.git", dest)
    seen: set[str] = set()
    n = _ingest_markdown_tree(
        store,
        source="hacktricks-cloud",
        root=dest,
        root_label="HackTricks Cloud",
        url_base="https://github.com/hacktricks-wiki/hacktricks-cloud/blob/master",
        category_override="cloud",
        seen_rel_paths=seen,
    )
    pruned = store.prune_missing_source_docs("hacktricks-cloud", seen)
    log(f"hacktricks-cloud: indexed {n} new/updated docs, pruned {pruned} (rev {rev})")
    return rev


def ingest_payloads(store: KnowledgeStore, src_dir: Path) -> str:
    repos = [
        ("PayloadsAllTheThings", "https://github.com/swisskyrepo/PayloadsAllTheThings.git", "PayloadsAllTheThings", None),
        ("InternalAllTheThings", "https://github.com/swisskyrepo/InternalAllTheThings.git", "InternalAllTheThings", "ad"),
    ]
    revs = []
    total = 0
    seen: set[str] = set()
    for folder, url, label, cat_ov in repos:
        dest = src_dir / folder
        rev = _git_sync(url, dest)
        revs.append(f"{folder}:{rev}")
        total += _ingest_markdown_tree(
            store,
            source="payloads",
            root=dest,
            root_label=label,
            url_base=url.removesuffix(".git") + "/blob/master",
            prefix_rel=folder,
            category_override=cat_ov,
            seen_rel_paths=seen,
        )
    pruned = store.prune_missing_source_docs("payloads", seen)
    log(f"payloads: indexed {total} new/updated docs, pruned {pruned} ({', '.join(revs)})")
    return ",".join(revs)


def ingest_owasp(store: KnowledgeStore, src_dir: Path) -> str:
    repos: list[tuple[str, str, str, str, Optional[list[str]]]] = [
        ("owasp-wstg", "https://github.com/OWASP/wstg.git", "OWASP WSTG", "web", None),
        ("owasp-cheatsheets", "https://github.com/OWASP/CheatSheetSeries.git", "OWASP CheatSheets", "web", None),
        ("owasp-api", "https://github.com/OWASP/API-Security.git", "OWASP API Security 2023", "api", ["editions/2023/en"]),
        ("owasp-mastg", "https://github.com/OWASP/owasp-mastg.git", "OWASP MASTG", "mobile", None),
    ]
    revs = []
    total = 0
    seen: set[str] = set()
    for folder, url, label, cat_ov, sparse in repos:
        dest = src_dir / folder
        rev = _git_sync(url, dest, sparse_paths=sparse)
        revs.append(f"{folder}:{rev}")
        root_dir = dest / sparse[0] if (sparse and (dest / sparse[0]).exists()) else dest
        sub_url = url.removesuffix(".git") + "/blob/master" + (f"/{sparse[0]}" if sparse else "")
        total += _ingest_markdown_tree(
            store,
            source="owasp",
            root=root_dir,
            root_label=label,
            url_base=sub_url,
            prefix_rel=folder,
            category_override=cat_ov,
            extra_tags=["owasp"],
            seen_rel_paths=seen,
        )
    pruned = store.prune_missing_source_docs("owasp", seen)
    log(f"owasp: indexed {total} new/updated docs, pruned {pruned} ({', '.join(revs)})")
    return ",".join(revs)


def ingest_privesc_bins(store: KnowledgeStore, src_dir: Path) -> str:
    revs = []
    total = 0
    seen: set[str] = set()

    # GTFOBins
    gtfo = src_dir / "gtfobins"
    revs.append("gtfobins:" + _git_sync("https://github.com/GTFOBins/GTFOBins.github.io.git", gtfo))
    gtfo_dir = gtfo / "_gtfobins"
    if gtfo_dir.exists():
        gtfo_files = [p for p in sorted(gtfo_dir.glob("*")) if p.is_file()]
        gtfo_raw_by_name: dict[str, tuple[str, dict]] = {}
        for p in gtfo_files:
            bname = p.name[:-3] if p.name.endswith(".md") else p.name
            raw_txt = p.read_text(encoding="utf-8", errors="ignore")
            meta_obj, _ = strip_frontmatter(raw_txt)
            if isinstance(meta_obj, dict):
                gtfo_raw_by_name[bname] = (raw_txt, meta_obj)

        for p in gtfo_files:
            bin_name = p.name[:-3] if p.name.endswith(".md") else p.name
            entry = gtfo_raw_by_name.get(bin_name)
            if entry is None:
                continue
            raw, meta = entry
            alias_target = ""
            effective_meta = meta
            hash_input = raw
            visited_aliases = {bin_name}
            while (
                isinstance(effective_meta, dict)
                and not isinstance(effective_meta.get("functions"), dict)
                and isinstance(effective_meta.get("alias"), str)
            ):
                next_alias = effective_meta["alias"].strip()
                if not next_alias or next_alias in visited_aliases:
                    effective_meta = {}
                    break
                visited_aliases.add(next_alias)
                target_entry = gtfo_raw_by_name.get(next_alias)
                if target_entry is None:
                    effective_meta = {}
                    break
                target_raw, effective_meta = target_entry
                alias_target = next_alias
                hash_input += "\n#alias:" + target_raw

            funcs = effective_meta.get("functions") if isinstance(effective_meta, dict) else None
            if not isinstance(funcs, dict):
                continue

            c_hash = versioned_hash(hash_input)
            rel_key = f"gtfobins/{p.name}"
            seen.add(rel_key)
            if store.document_unchanged("privesc-bins", rel_key, c_hash):
                continue

            lines = [f"# GTFOBins: {bin_name}"]
            if alias_target:
                lines.append(f"Alias for `{alias_target}`.")
            top_comment = meta.get("comment") or (effective_meta.get("comment") if alias_target else None)
            if top_comment:
                lines.append(str(top_comment).strip())

            extra_tags: list[str] = ["gtfobins", "linux", "privesc", bin_name]
            if alias_target:
                extra_tags.append(alias_target)

            for fn_name, items in funcs.items():
                extra_tags.append(str(fn_name))
                lines.append(f"\n## {fn_name}")
                if isinstance(items, list):
                    for it in items:
                        if not isinstance(it, dict):
                            continue
                        item_desc = it.get("comment") or it.get("description")
                        if item_desc:
                            lines.append(str(item_desc).strip())
                        if it.get("from"):
                            lines.append(f"Inherits from `{it['from']}`.")
                        if it.get("code"):
                            lines.append(f"```sh\n{it['code']}\n```")
                        ctxs = it.get("contexts")
                        if isinstance(ctxs, dict) and ctxs:
                            ctx_names = [str(k) for k in ctxs.keys()]
                            extra_tags.extend(ctx_names)
                            lines.append(f"Contexts: {', '.join(ctx_names)}")
                            for ctx_name, ctx_val in ctxs.items():
                                if not isinstance(ctx_val, dict):
                                    continue
                                cap_list = ctx_val.get("list")
                                if isinstance(cap_list, list) and cap_list:
                                    caps = [str(c) for c in cap_list if c]
                                    extra_tags.extend(caps)
                                    lines.append(f"{ctx_name} capabilities: {', '.join(caps)}")
                                ctx_comment = ctx_val.get("comment") or ctx_val.get("description")
                                if ctx_comment:
                                    lines.append(f"{ctx_name}: {str(ctx_comment).strip()}")
                                ctx_code = ctx_val.get("code")
                                if ctx_code:
                                    lines.append(f"Context `{ctx_name}`:\n```sh\n{ctx_code}\n```")

            body = "\n".join(lines).strip()
            sections = chunk_markdown(
                body,
                doc_title=f"GTFOBins: {bin_name}",
                root_breadcrumb=f"GTFOBins > {bin_name}",
                min_section_chars=1,
            )
            if sections:
                url_name = alias_target or bin_name
                store.upsert_document(
                    source="privesc-bins",
                    category="privesc",
                    rel_path=rel_key,
                    title=f"GTFOBins: {bin_name}",
                    url=f"https://gtfobins.github.io/gtfobins/{url_name}/",
                    tags=list(dict.fromkeys(extra_tags)),
                    cves=[],
                    full_text=body,
                    sections_with_chunks=sections,
                    content_hash=c_hash,
                )
                total += 1
        store.conn.commit()

    # LOLBAS
    lolbas = src_dir / "lolbas"
    revs.append("lolbas:" + _git_sync("https://github.com/LOLBAS-Project/LOLBAS.git", lolbas))
    yml_dir = lolbas / "yml"
    if yml_dir.exists():
        for p in _iter_files(yml_dir, {".yml", ".yaml"}):
            raw = p.read_text(encoding="utf-8", errors="ignore")
            c_hash = versioned_hash(raw)
            rel_key = f"lolbas/{p.relative_to(yml_dir)}"
            seen.add(rel_key)
            if store.document_unchanged("privesc-bins", rel_key, c_hash):
                continue
            try:
                data = yaml.safe_load(raw)
            except Exception:
                continue
            if not isinstance(data, dict) or not data.get("Name"):
                continue
            name = str(data["Name"])
            desc = str(data.get("Description", ""))
            lines = [f"# LOLBAS: {name}", desc]
            mitre_ids = []
            for cmd in (data.get("Commands") or [])[:20]:
                if not isinstance(cmd, dict):
                    continue
                cat_c = str(cmd.get("Category", ""))
                mitre_id = str(cmd.get("MitreID", ""))
                if mitre_id:
                    mitre_ids.append(mitre_id)
                lines.append(f"\n## {cat_c} ({mitre_id})" if mitre_id else f"\n## {cat_c}")
                if cmd.get("Description"):
                    lines.append(str(cmd["Description"]))
                if cmd.get("Command"):
                    lines.append(f"```cmd\n{cmd['Command']}\n```")
            body = "\n".join(lines).strip()
            sections = chunk_markdown(body, doc_title=f"LOLBAS: {name}", root_breadcrumb=f"LOLBAS > {name}")
            if sections:
                store.upsert_document(
                    source="privesc-bins",
                    category="privesc",
                    rel_path=rel_key,
                    title=f"LOLBAS: {name}",
                    url=f"https://lolbas-project.github.io/",
                    tags=list(dict.fromkeys(["lolbas", "windows", "privesc", name, *mitre_ids])),
                    cves=[],
                    full_text=body,
                    sections_with_chunks=sections,
                    content_hash=c_hash,
                )
                total += 1
        store.conn.commit()

    # WADComs
    wadcoms = src_dir / "wadcoms"
    revs.append("wadcoms:" + _git_sync("https://github.com/WADComs/WADComs.github.io.git", wadcoms))
    wad_dir = wadcoms / "_wadcoms"
    if wad_dir.exists():
        for p in sorted(wad_dir.glob("*.md")):
            raw = p.read_text(encoding="utf-8", errors="ignore")
            c_hash = versioned_hash(raw)
            rel_key = f"wadcoms/{p.name}"
            seen.add(rel_key)
            if store.document_unchanged("privesc-bins", rel_key, c_hash):
                continue
            meta, _ = strip_frontmatter(raw)
            if not isinstance(meta, dict) or not meta:
                continue
            desc = str(meta.get("description", ""))
            cmd = str(meta.get("command", ""))
            services = meta.get("services") or []
            attack_types = meta.get("attack_types") or []
            title = f"WADComs: {p.stem}"
            body = (
                f"# {title}\n"
                f"Services: {', '.join(map(str, services))} | Attack types: {', '.join(map(str, attack_types))}\n\n"
                f"{desc}\n\n```sh\n{cmd}\n```"
            ).strip()
            store.upsert_document(
                source="privesc-bins",
                category="ad",
                rel_path=rel_key,
                title=title,
                url="https://wadcoms.github.io/",
                tags=list(dict.fromkeys(["wadcoms", "ad", p.stem, *map(str, services), *map(str, attack_types)])),
                cves=[],
                full_text=body,
                sections_with_chunks=[(title, f"WADComs > {p.stem}", body, _split_section_to_chunks(body))],
                content_hash=c_hash,
            )
            total += 1
        store.conn.commit()

    pruned = store.prune_missing_source_docs("privesc-bins", seen)
    log(f"privesc-bins: indexed {total} new/updated docs, pruned {pruned} ({', '.join(revs)})")
    return ",".join(revs)


def ingest_mitre_attack(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "mitre-attack"
    rev = _git_sync("https://github.com/mitre-attack/attack-stix-data.git", dest)
    bundles = [
        ("enterprise", dest / "enterprise-attack" / "enterprise-attack.json"),
        ("mobile", dest / "mobile-attack" / "mobile-attack.json"),
        ("ics", dest / "ics-attack" / "ics-attack.json"),
    ]
    total = 0
    for domain, path in bundles:
        if not path.exists():
            continue
        bundle = json.loads(path.read_text(encoding="utf-8"))
        for doc in parse_mitre_stix(bundle, domain):
            c_hash = versioned_hash(doc["full_text"])
            if store.document_unchanged("mitre-attack", doc["rel_path"], c_hash):
                continue
            store.upsert_document(
                source="mitre-attack",
                category=doc["category"],
                rel_path=doc["rel_path"],
                title=doc["title"],
                url=doc["url"],
                tags=doc["tags"],
                cves=doc["cves"],
                full_text=doc["full_text"],
                sections_with_chunks=doc["sections"],
                content_hash=c_hash,
            )
            total += 1
        store.conn.commit()
    log(f"mitre-attack: indexed {total} new/updated techniques (rev {rev})")
    return rev


def ingest_atomic_red_team(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "atomic-red-team"
    rev = _git_sync("https://github.com/redcanaryco/atomic-red-team.git", dest, sparse_paths=["atomics"])
    atomics_dir = dest / "atomics"
    total = 0
    if atomics_dir.exists():
        for p in _iter_files(atomics_dir, {".yaml", ".yml"}):
            if not p.stem.startswith("T"):
                continue
            raw = p.read_text(encoding="utf-8", errors="ignore")
            rel = str(p.relative_to(atomics_dir))
            c_hash = versioned_hash(raw)
            if store.document_unchanged("atomic-red-team", rel, c_hash):
                continue
            parsed = parse_atomic_yaml(raw, rel)
            if not parsed:
                continue
            store.upsert_document(
                source="atomic-red-team",
                category=parsed["category"],
                rel_path=rel,
                title=parsed["title"],
                url=parsed["url"],
                tags=parsed["tags"],
                cves=parsed["cves"],
                full_text=parsed["full_text"],
                sections_with_chunks=parsed["sections"],
                content_hash=c_hash,
            )
            total += 1
            if total % 150 == 0:
                store.conn.commit()
        store.conn.commit()
    log(f"atomic-red-team: indexed {total} new/updated techniques (rev {rev})")
    return rev


def ingest_nuclei(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "nuclei-templates"
    rev = _git_sync("https://github.com/projectdiscovery/nuclei-templates.git", dest)
    total = 0
    batch = 0
    for p in _iter_files(dest, {".yaml", ".yml"}, max_bytes=120_000):
        rel = str(p.relative_to(dest))
        if rel.startswith(".") or rel.startswith("helpers/"):
            continue
        raw = p.read_text(encoding="utf-8", errors="ignore")
        c_hash = versioned_hash(raw)
        if store.document_unchanged("nuclei", rel, c_hash):
            continue
        parsed = parse_nuclei_yaml(raw, rel)
        if not parsed:
            continue
        store.upsert_document(
            source="nuclei",
            category=parsed["category"],
            rel_path=rel,
            title=parsed["title"],
            url=parsed["url"],
            tags=parsed["tags"],
            cves=parsed["cves"],
            full_text=parsed["full_text"],
            sections_with_chunks=parsed["sections"],
            cve_entries=parsed["cve_entries"],
            content_hash=c_hash,
        )
        total += 1
        batch += 1
        if batch >= 400:
            store.conn.commit()
            batch = 0
    if batch:
        store.conn.commit()
    log(f"nuclei: indexed {total} new/updated templates (rev {rev})")
    return rev


def ingest_cisa_kev(store: KnowledgeStore, src_dir: Path) -> str:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    resp = httpx.get(url, timeout=60.0, follow_redirects=True)
    resp.raise_for_status()
    data = resp.json()
    version = str(data.get("catalogVersion", ""))
    vulns = data.get("vulnerabilities") or []
    total = 0
    for v in vulns:
        cve = str(v.get("cveID", "")).strip().upper()
        if not cve:
            continue
        vendor = str(v.get("vendorProject", "")).strip()
        product = str(v.get("product", "")).strip()
        vname = str(v.get("vulnerabilityName", "")).strip()
        desc = str(v.get("shortDescription", "")).strip()
        action = str(v.get("requiredAction", "")).strip()
        ransomware = str(v.get("knownRansomwareCampaignUse", "")).strip()
        cwes = v.get("cwes") or []
        date_added = str(v.get("dateAdded", "")).strip()

        body = (
            f"# CISA KEV {cve}: {vname}\n"
            f"Vendor/Product: {vendor} {product} | Date Added: {date_added} | "
            f"Known Ransomware Use: {ransomware} | CWE: {', '.join(cwes)}\n\n"
            f"{desc}\n\n"
            f"Required Action: {action}"
        ).strip()
        c_hash = versioned_hash(body)
        if store.document_unchanged("cisa-kev", cve, c_hash):
            continue
        store.upsert_document(
            source="cisa-kev",
            category="cve",
            rel_path=cve,
            title=f"CISA KEV {cve}: {vname}",
            url=f"https://nvd.nist.gov/vuln/detail/{cve}",
            tags=list(dict.fromkeys(["cisa-kev", "kev", "exploited", vendor, product, *cwes])),
            cves=[cve],
            full_text=body,
            sections_with_chunks=[(f"CISA KEV {cve}", f"CISA KEV > {cve} ({vendor} {product})", body, _split_section_to_chunks(body))],
            cve_entries=[(cve, "critical", True, f"[CISA KEV] {vendor} {product}: {vname}")],
            content_hash=c_hash,
        )
        total += 1
    store.conn.commit()
    log(f"cisa-kev: indexed {total} new/updated KEV entries (catalog {version})")
    return version


# ---- Phase 2 Ingesters ----

def ingest_exploitdb(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "exploitdb"
    rev = _git_sync("https://gitlab.com/exploit-database/exploitdb.git", dest)
    csv_path = dest / "files_exploits.csv"
    if not csv_path.exists():
        raise FileNotFoundError(f"missing {csv_path}")

    kev_cves = {
        str(r[0]).upper()
        for r in store.conn.execute("SELECT DISTINCT cve_id FROM cve_index WHERE is_kev = 1").fetchall()
    }
    seen: set[str] = set()
    total = 0
    batch = 0
    with csv_path.open("r", encoding="utf-8", errors="ignore", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            edb_id = str(row.get("id", "")).strip()
            file_rel = str(row.get("file", "")).strip()
            desc = str(row.get("description", "")).strip()
            date_pub = str(row.get("date_published", "")).strip()
            etype = str(row.get("type", "")).strip()
            platform = str(row.get("platform", "")).strip()
            codes = str(row.get("codes", "")).strip()
            if not edb_id or not desc:
                continue

            # Keep modern/relevant exploits (2015+) or any exploit with a CVE
            year = int(date_pub[:4]) if len(date_pub) >= 4 and date_pub[:4].isdigit() else 0
            cves = extract_cves(codes + " " + desc)
            if year < 2015 and not cves:
                continue

            code_snippet = ""
            exp_file = dest / file_rel
            if exp_file.is_file() and exp_file.stat().st_size <= 32_000:
                try:
                    code_snippet = exp_file.read_text(encoding="utf-8", errors="ignore")[:3500]
                except OSError:
                    code_snippet = ""

            body = (
                f"# Exploit-DB EDB-{edb_id}: {desc}\n"
                f"Platform: {platform} | Type: {etype} | Published: {date_pub}"
                + (f" | CVEs: {', '.join(cves)}" if cves else "")
            )
            if code_snippet.strip():
                body += f"\n\n```\n{code_snippet.strip()}\n```"

            c_hash = versioned_hash(body)
            rel_key = f"edb-{edb_id}"
            seen.add(rel_key)
            if store.document_unchanged("exploitdb", rel_key, c_hash):
                continue
            should_embed = (etype.lower() != "dos") and (year >= 2018 or any(c in kev_cves for c in cves))
            cve_entries = [(c, "", False, f"Exploit-DB EDB-{edb_id} ({platform}/{etype}): {desc}") for c in cves]
            store.upsert_document(
                source="exploitdb",
                category="exploits",
                rel_path=rel_key,
                title=f"EDB-{edb_id}: {desc}",
                url=f"https://www.exploit-db.com/exploits/{edb_id}",
                tags=list(dict.fromkeys(["exploitdb", platform, etype])),
                cves=cves,
                full_text=body,
                sections_with_chunks=[(f"EDB-{edb_id}", f"Exploit-DB > {platform} > EDB-{edb_id} {desc[:80]}", body, _split_section_to_chunks(body))],
                cve_entries=cve_entries or None,
                content_hash=c_hash,
                embed_chunks=should_embed,
            )
            total += 1
            batch += 1
            if batch >= 400:
                store.conn.commit()
                batch = 0
    if batch:
        store.conn.commit()
    pruned = store.prune_missing_source_docs("exploitdb", seen)
    log(f"exploitdb: indexed {total} new/updated exploits, pruned {pruned} (rev {rev})")
    return rev


def ingest_bugbounty_writeups(store: KnowledgeStore, src_dir: Path) -> str:
    repos = [
        ("bugbounty-cheatsheet", "https://github.com/EdOverflow/bugbounty-cheatsheet.git", "BugBounty Cheatsheet", "writeups", ["bug-bounty", "cheatsheet"]),
        ("awesome-waf", "https://github.com/0xInfection/Awesome-WAF.git", "Awesome WAF", "web", ["waf", "waf-bypass"]),
        ("ad-exploitation-cheatsheet", "https://github.com/S1ckB0y1337/Active-Directory-Exploitation-Cheat-Sheet.git", "AD Exploitation Cheat Sheet", "ad", ["ad", "active-directory"]),
    ]
    revs = []
    total = 0
    seen: set[str] = set()
    all_ok = True
    for folder, url, label, cat_ov, tags in repos:
        dest = src_dir / folder
        try:
            rev = _git_sync(url, dest)
            revs.append(f"{folder}:{rev}")
            total += _ingest_markdown_tree(
                store,
                source="bugbounty-writeups",
                root=dest,
                root_label=label,
                url_base=url.removesuffix(".git") + "/blob/master",
                prefix_rel=folder,
                category_override=cat_ov,
                extra_tags=tags,
                skip_link_farms=True,
                seen_rel_paths=seen,
            )
        except Exception as e:
            all_ok = False
            if store.conn.in_transaction:
                store.conn.rollback()
            log(f"bugbounty-writeups ({folder}) warning: {e}")
    pruned = store.prune_missing_source_docs("bugbounty-writeups", seen) if all_ok else 0
    log(f"bugbounty-writeups: indexed {total} new/updated docs, pruned {pruned} ({', '.join(revs)})")
    return ",".join(revs)


def ingest_poc_in_github(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "poc-in-github"
    end_year = datetime.date.today().year
    years = [str(y) for y in range(2018, end_year + 1)]
    rev = _git_sync("https://github.com/nomi-sec/PoC-in-GitHub.git", dest, sparse_paths=years)
    total = 0
    batch = 0
    for y in years:
        ydir = dest / y
        if not ydir.exists():
            continue
        for p in _iter_files(ydir, {".json"}, max_bytes=250_000):
            if not p.name.upper().startswith("CVE-"):
                continue
            rel = str(p.relative_to(dest))
            raw = p.read_text(encoding="utf-8", errors="ignore")
            c_hash = versioned_hash(raw)
            if store.document_unchanged("poc-in-github", rel, c_hash):
                continue
            try:
                entries = json.loads(raw)
            except Exception:
                continue
            parsed = parse_poc_in_github_json(p.stem, entries)
            if not parsed:
                continue
            store.upsert_document(
                source="poc-in-github",
                category=parsed["category"],
                rel_path=rel,
                title=parsed["title"],
                url=parsed["url"],
                tags=parsed["tags"],
                cves=parsed["cves"],
                full_text=parsed["full_text"],
                sections_with_chunks=parsed["sections"],
                cve_entries=parsed["cve_entries"],
                content_hash=c_hash,
            )
            total += 1
            batch += 1
            if batch >= 400:
                store.conn.commit()
                batch = 0
    if batch:
        store.conn.commit()
    log(f"poc-in-github: indexed {total} new/updated CVE PoC lists 2018-{end_year} (rev {rev})")
    return rev


def ingest_sigma_rules(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "sigma"
    rev = _git_sync("https://github.com/SigmaHQ/sigma.git", dest, sparse_paths=["rules"])
    rules_dir = dest / "rules"
    total = 0
    batch = 0
    if rules_dir.exists():
        for p in _iter_files(rules_dir, {".yml", ".yaml"}, max_bytes=80_000):
            rel = str(p.relative_to(rules_dir))
            raw = p.read_text(encoding="utf-8", errors="ignore")
            c_hash = versioned_hash(raw)
            if store.document_unchanged("sigma-rules", rel, c_hash):
                continue
            parsed = parse_sigma_yaml(raw, rel)
            if not parsed:
                continue
            store.upsert_document(
                source="sigma-rules",
                category=parsed["category"],
                rel_path=rel,
                title=parsed["title"],
                url=parsed["url"],
                tags=parsed["tags"],
                cves=parsed["cves"],
                full_text=parsed["full_text"],
                sections_with_chunks=parsed["sections"],
                cve_entries=parsed["cve_entries"],
                content_hash=c_hash,
            )
            total += 1
            batch += 1
            if batch >= 400:
                store.conn.commit()
                batch = 0
    if batch:
        store.conn.commit()
    log(f"sigma-rules: indexed {total} new/updated detection rules (rev {rev})")
    return rev


def ingest_cvelist_v5(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "cvelistV5"
    end_year = datetime.date.today().year
    years = [f"cves/{y}" for y in range(2020, end_year + 1)]
    rev = _git_sync("https://github.com/CVEProject/cvelistV5.git", dest, sparse_paths=years)
    # Dual-tier indexing: 100% of CVEs go to cve_index + FTS5; only high-signal CVEs
    # (CVSS >= 7.0 / high / critical, or already referenced by CISA KEV / Nuclei /
    # Exploit-DB / PoC-in-GitHub) are queued for dense vector embeddings.
    known_cves = store.known_cve_ids(exclude_source="cvelist-v5")
    seen: set[str] = set()
    total = 0
    high_signal = 0
    lexical_only = 0
    batch = 0
    for y in years:
        ydir = dest / y
        if not ydir.exists():
            continue
        for p in _iter_files(ydir, {".json"}, max_bytes=200_000):
            if not p.name.startswith("CVE-"):
                continue
            rel = str(p.relative_to(dest))
            raw = p.read_text(encoding="utf-8", errors="ignore")
            c_hash = versioned_hash(raw)
            if store.document_unchanged("cvelist-v5", rel, c_hash):
                seen.add(rel)
                continue
            try:
                data = json.loads(raw)
            except Exception:
                continue
            parsed = parse_cve_v5_json(data, rel)
            if not parsed:
                continue
            seen.add(rel)
            cve_id = parsed["cves"][0]
            should_embed = bool(parsed.get("is_high_signal") or cve_id in known_cves)
            store.upsert_document(
                source="cvelist-v5",
                category="cve",
                rel_path=rel,
                title=parsed["title"],
                url=parsed["url"],
                tags=parsed["tags"],
                cves=parsed["cves"],
                full_text=parsed["full_text"],
                sections_with_chunks=parsed["sections"],
                cve_entries=parsed["cve_entries"],
                package_entries=parsed.get("package_entries"),
                content_hash=c_hash,
                embed_chunks=should_embed,
            )
            total += 1
            if should_embed:
                high_signal += 1
            else:
                lexical_only += 1
            batch += 1
            if batch >= 500:
                store.conn.commit()
                batch = 0
    if batch:
        store.conn.commit()
    pruned = store.prune_missing_source_docs("cvelist-v5", seen)
    log(
        f"cvelist-v5: indexed {total} CVEs 2020-{end_year} "
        f"(vector-queued={high_signal}, lexical-only={lexical_only}, pruned={pruned}, rev {rev})"
    )
    return rev


def ingest_primus_seed(store: KnowledgeStore, src_dir: Path, max_docs: int = 15000) -> str:
    if not os.environ.get("HF_TOKEN") and not (Path.home() / ".cache" / "huggingface" / "token").exists():
        raise RuntimeError(
            "trendmicro-ailab/Primus-Seed is gated on Hugging Face; accept terms and set HF_TOKEN to ingest it."
        )
    from datasets import load_dataset

    ds = load_dataset("trendmicro-ailab/Primus-Seed", split="train", streaming=True)
    total = 0
    batch = 0
    for idx, row in enumerate(ds):
        if idx >= max_docs:
            break
        text = str(row.get("content") or row.get("text") or "").strip()
        if len(text) < 200:
            continue
        src_name = str(row.get("source") or row.get("type") or "primus").strip()
        rel_key = f"primus/{idx:06d}"
        c_hash = versioned_hash(text)
        if store.document_unchanged("primus-seed", rel_key, c_hash):
            continue
        first_line = text.splitlines()[0].lstrip("#").strip()[:160] or f"Primus-Seed #{idx}"
        sections = chunk_markdown(text[:30_000], doc_title=first_line, root_breadcrumb=f"Primus-Seed > {src_name} > {first_line}")
        if not sections:
            sections = [(first_line, f"Primus-Seed > {src_name}", text[:12_000], _split_section_to_chunks(text[:12_000]))]
        store.upsert_document(
            source="primus-seed",
            category="threat-intel",
            rel_path=rel_key,
            title=first_line,
            url="https://huggingface.co/datasets/trendmicro-ailab/Primus-Seed",
            tags=list(dict.fromkeys(["primus-seed", src_name, *extract_mitre_ids(text)])),
            cves=extract_cves(text),
            full_text=text[:30_000],
            sections_with_chunks=sections,
            content_hash=c_hash,
        )
        total += 1
        batch += 1
        if batch >= 250:
            store.conn.commit()
            batch = 0
    if batch:
        store.conn.commit()
    log(f"primus-seed: indexed {total} new/updated curated docs")
    return f"stream:{max_docs}"


# ---- Phase 3 Ingesters (Deep Bug Bounty, Exploit PoCs, Whitebox & Package Advisories) ----

def ingest_hackerone_disclosed(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "hackerone-disclosed"
    rev = _git_sync(
        "https://github.com/ajaysenr/HackerOne-Disclosed-Reports.git",
        dest,
        sparse_paths=["reports"],
    )
    reports_dir = dest / "reports"
    seen: set[str] = set()
    total = 0
    high_sig = 0
    lexical_only = 0
    batch = 0
    if reports_dir.exists():
        for p in _iter_files(reports_dir, {".md", ".markdown"}, max_bytes=300_000):
            rel = str(p.relative_to(reports_dir))
            try:
                raw = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            c_hash = versioned_hash(raw)
            if store.document_unchanged("hackerone-disclosed", rel, c_hash):
                seen.add(rel)
                continue
            parsed = parse_hackerone_report_md(raw, rel)
            if not parsed:
                continue
            seen.add(rel)
            should_embed = bool(parsed.get("is_high_signal"))
            store.upsert_document(
                source="hackerone-disclosed",
                category=parsed["category"],
                rel_path=rel,
                title=parsed["title"],
                url=parsed["url"],
                tags=parsed["tags"],
                cves=parsed["cves"],
                full_text=parsed["full_text"],
                sections_with_chunks=parsed["sections"],
                cve_entries=parsed["cve_entries"],
                content_hash=c_hash,
                embed_chunks=should_embed,
            )
            total += 1
            if should_embed:
                high_sig += 1
            else:
                lexical_only += 1
            batch += 1
            if batch >= 300:
                store.conn.commit()
                batch = 0
    if batch:
        store.conn.commit()
    pruned = store.prune_missing_source_docs("hackerone-disclosed", seen)
    log(
        f"hackerone-disclosed: indexed {total} disclosed reports "
        f"(vector-queued={high_sig}, lexical-only={lexical_only}, pruned={pruned}, rev {rev})"
    )
    return rev


def ingest_portswigger_labs(store: KnowledgeStore, src_dir: Path) -> str:
    repos = [
        ("portswigger-all-labs", "https://github.com/hanzalaghayasabbasi/portswigger-all-labs.git", "PortSwigger Labs"),
        ("portswigger-writeups", "https://github.com/M1SD4Q/Portswigger-Writeups.git", "PortSwigger Deep Writeups"),
    ]
    revs = []
    total = 0
    seen: set[str] = set()
    all_ok = True
    for folder, url, label in repos:
        dest = src_dir / folder
        try:
            rev = _git_sync(url, dest)
            revs.append(f"{folder}:{rev}")
            total += _ingest_markdown_tree(
                store,
                source="portswigger-labs",
                root=dest,
                root_label=label,
                url_base=url.removesuffix(".git") + "/blob/main",
                prefix_rel=folder,
                category_override="web",
                extra_tags=["portswigger", "web-security", "bug-bounty"],
                seen_rel_paths=seen,
            )
        except Exception as e:
            all_ok = False
            if store.conn.in_transaction:
                store.conn.rollback()
            log(f"portswigger-labs ({folder}) warning: {e}")
    pruned = store.prune_missing_source_docs("portswigger-labs", seen) if all_ok else 0
    log(f"portswigger-labs: indexed {total} new/updated docs, pruned {pruned} ({', '.join(revs)})")
    return ",".join(revs)


def ingest_bounty_methodology(store: KnowledgeStore, src_dir: Path) -> str:
    repos = [
        ("howtohunt", "https://github.com/KathanP19/HowToHunt.git", "HowToHunt", None, None, ["bug-bounty", "methodology"]),
        ("advanced-sqli", "https://github.com/kleiton0x00/Advanced-SQL-Injection-Cheatsheet.git", "Advanced SQLi", "web", None, ["sqli", "waf-bypass"]),
        ("owasp-llm", "https://github.com/OWASP/www-project-top-10-for-large-language-model-applications.git", "OWASP LLM Top 10", "web", ["2_0_vulns"], ["llm", "ai-security", "owasp"]),
        ("owasp-asvs", "https://github.com/OWASP/ASVS.git", "OWASP ASVS", "web", ["5.0/en"], ["asvs", "checklist", "owasp"]),
    ]
    revs = []
    total = 0
    seen: set[str] = set()
    all_ok = True
    for folder, url, label, cat_ov, sparse, tags in repos:
        dest = src_dir / folder
        try:
            rev = _git_sync(url, dest, sparse_paths=sparse)
            revs.append(f"{folder}:{rev}")
            root_dir = dest / sparse[0] if (sparse and (dest / sparse[0]).exists()) else dest
            total += _ingest_markdown_tree(
                store,
                source="bounty-methodology",
                root=root_dir,
                root_label=label,
                url_base=url.removesuffix(".git") + "/blob/main",
                prefix_rel=folder,
                category_override=cat_ov,
                extra_tags=tags,
                seen_rel_paths=seen,
            )
        except Exception as e:
            all_ok = False
            if store.conn.in_transaction:
                store.conn.rollback()
            log(f"bounty-methodology ({folder}) warning: {e}")
    pruned = store.prune_missing_source_docs("bounty-methodology", seen) if all_ok else 0
    log(f"bounty-methodology: indexed {total} new/updated docs, pruned {pruned} ({', '.join(revs)})")
    return ",".join(revs)


def ingest_the_hacker_recipes(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "the-hacker-recipes"
    rev = _git_sync(
        "https://github.com/The-Hacker-Recipes/The-Hacker-Recipes.git",
        dest,
        sparse_paths=["docs"],
    )
    root = dest / "docs" if (dest / "docs").exists() else dest
    seen: set[str] = set()
    n = _ingest_markdown_tree(
        store,
        source="the-hacker-recipes",
        root=root,
        root_label="The Hacker Recipes",
        url_base="https://github.com/The-Hacker-Recipes/The-Hacker-Recipes/blob/main/docs",
        extra_tags=["the-hacker-recipes"],
        seen_rel_paths=seen,
    )
    pruned = store.prune_missing_source_docs("the-hacker-recipes", seen)
    log(f"the-hacker-recipes: indexed {n} new/updated docs, pruned {pruned} (rev {rev})")
    return rev


def ingest_hacking_the_cloud(store: KnowledgeStore, src_dir: Path) -> str:
    repos = [
        ("hacking-the-cloud", "https://github.com/Hacking-the-Cloud/hackingthe.cloud.git", "HackingTheCloud", ["content"], ["cloud", "aws", "gcp", "azure"]),
        ("stratus-red-team", "https://github.com/DataDog/stratus-red-team.git", "Stratus Red Team", ["docs/attack-techniques"], ["cloud", "stratus", "k8s"]),
    ]
    revs = []
    total = 0
    for folder, url, label, sparse, tags in repos:
        dest = src_dir / folder
        try:
            rev = _git_sync(url, dest, sparse_paths=sparse)
            revs.append(f"{folder}:{rev}")
            root_dir = dest / sparse[0] if (dest / sparse[0]).exists() else dest
            total += _ingest_markdown_tree(
                store,
                source="hacking-the-cloud",
                root=root_dir,
                root_label=label,
                url_base=url.removesuffix(".git") + "/blob/main/" + sparse[0],
                prefix_rel=folder,
                category_override="cloud",
                extra_tags=tags,
            )
        except Exception as e:
            if store.conn.in_transaction:
                store.conn.rollback()
            log(f"hacking-the-cloud ({folder}) warning: {e}")
    log(f"hacking-the-cloud: indexed {total} new/updated docs ({', '.join(revs)})")
    return ",".join(revs)


def ingest_vulhub_pocs(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "vulhub"
    rev = _git_sync("https://github.com/vulhub/vulhub.git", dest)
    total = 0
    batch = 0
    for p in _iter_files(dest, {".md"}, max_bytes=200_000):
        # Keep only English lab README.md inside product/vuln subdirectories
        if p.name.lower() != "readme.md" or p.parent == dest:
            continue
        rel = str(p.relative_to(dest))
        try:
            raw = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if len(raw.strip()) < 100:
            continue
        c_hash = versioned_hash(raw)
        if store.document_unchanged("vulhub-pocs", rel, c_hash):
            continue
        parts = Path(rel).parent.parts
        title_line = ""
        for ln in raw.splitlines()[:6]:
            if ln.startswith("# "):
                title_line = ln[2:].strip()
                break
        title = title_line or " / ".join(parts[-2:])
        bc = " > ".join(["Vulhub", *parts[-2:]])
        sections = chunk_markdown(raw[:40_000], doc_title=title[:200], root_breadcrumb=bc)
        if not sections:
            continue
        cves = extract_cves(rel + "\n" + raw)
        cve_entries = [(c, "", False, f"Vulhub PoC ({'/'.join(parts[-2:])}): {title[:180]}") for c in cves[:8]] or None
        store.upsert_document(
            source="vulhub-pocs",
            category="exploits",
            rel_path=rel,
            title=f"Vulhub: {title}"[:240],
            url=f"https://github.com/vulhub/vulhub/blob/master/{rel}",
            tags=list(dict.fromkeys(["vulhub", "poc", "exploit", *(parts[:2]), *cves[:4]])),
            cves=cves,
            full_text=raw[:40_000],
            sections_with_chunks=sections,
            cve_entries=cve_entries,
            content_hash=c_hash,
        )
        total += 1
        batch += 1
        if batch >= 200:
            store.conn.commit()
            batch = 0
    if batch:
        store.conn.commit()
    log(f"vulhub-pocs: indexed {total} English CVE/exploit PoC walkthroughs (rev {rev})")
    return rev


def ingest_metasploit_docs(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "metasploit-docs"
    rev = _git_sync(
        "https://github.com/rapid7/metasploit-framework.git",
        dest,
        sparse_paths=["documentation/modules"],
    )
    mod_root = dest / "documentation" / "modules"
    seen: set[str] = set()
    total = 0
    batch = 0
    if mod_root.exists():
        for p in _iter_files(mod_root, {".md"}, max_bytes=200_000):
            if p.name.lower() in SKIP_MD_NAMES or p.name.lower() == "module_doc_template.md":
                continue
            rel = str(p.relative_to(mod_root))
            try:
                raw = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if len(raw.strip()) < 100:
                continue
            c_hash = versioned_hash(raw)
            if store.document_unchanged("metasploit-docs", rel, c_hash):
                seen.add(rel)
                continue
            mod_name = rel.removesuffix(".md")
            title_stem = p.stem.replace("_", " ").strip()
            bc = " > ".join(["Metasploit", *Path(mod_name).parts[:3], title_stem])
            sections = chunk_markdown(raw[:35_000], doc_title=mod_name, root_breadcrumb=bc, min_body_chars=60)
            if not sections:
                continue
            seen.add(rel)
            cves = extract_cves(mod_name.replace("_", "-") + "\n" + raw)
            cve_entries = [(c, "", False, f"Metasploit module {mod_name}") for c in cves[:8]] or None
            store.upsert_document(
                source="metasploit-docs",
                category="exploits",
                rel_path=rel,
                title=f"MSF {mod_name}"[:240],
                url=f"https://github.com/rapid7/metasploit-framework/blob/master/documentation/modules/{rel}",
                tags=list(dict.fromkeys(["metasploit", "exploit", *(Path(mod_name).parts[:2]), *cves[:4]])),
                cves=cves,
                full_text=raw[:35_000],
                sections_with_chunks=sections,
                cve_entries=cve_entries,
                content_hash=c_hash,
            )
            total += 1
            batch += 1
            if batch >= 250:
                store.conn.commit()
                batch = 0
    if batch:
        store.conn.commit()
    pruned = store.prune_missing_source_docs("metasploit-docs", seen)
    log(f"metasploit-docs: indexed {total} module docs, pruned {pruned} (rev {rev})")
    return rev


def ingest_trickest_cve(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "trickest-cve"
    end_year = datetime.date.today().year
    years = [str(y) for y in range(2021, end_year + 1)]
    rev = _git_sync("https://github.com/trickest/cve.git", dest, sparse_paths=years)
    seen: set[str] = set()
    total = 0
    batch = 0
    for y in years:
        ydir = dest / y
        if not ydir.exists():
            continue
        for p in _iter_files(ydir, {".md"}, max_bytes=160_000):
            if not p.name.upper().startswith("CVE-"):
                continue
            rel = str(p.relative_to(dest))
            try:
                raw = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            c_hash = versioned_hash(raw)
            if store.document_unchanged("trickest-cve", rel, c_hash):
                seen.add(rel)
                continue
            parsed = parse_trickest_cve_md(raw, rel)
            if not parsed:
                continue
            seen.add(rel)
            store.upsert_document(
                source="trickest-cve",
                category=parsed["category"],
                rel_path=rel,
                title=parsed["title"],
                url=parsed["url"],
                tags=parsed["tags"],
                cves=parsed["cves"],
                full_text=parsed["full_text"],
                sections_with_chunks=parsed["sections"],
                cve_entries=parsed["cve_entries"],
                content_hash=c_hash,
                embed_chunks=False,
            )
            total += 1
            batch += 1
            if batch >= 400:
                store.conn.commit()
                batch = 0
    if batch:
        store.conn.commit()
    pruned = store.prune_missing_source_docs("trickest-cve", seen)
    log(f"trickest-cve: indexed {total} PoC-backed CVEs 2021-{end_year} (lexical-only, pruned {pruned}, rev {rev})")
    return rev


def ingest_ghsa_advisories(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "ghsa-advisories"
    end_year = datetime.date.today().year
    years = [f"advisories/github-reviewed/{y}" for y in range(2022, end_year + 1)]
    rev = _git_sync("https://github.com/github/advisory-database.git", dest, sparse_paths=years)
    total = 0
    high_sig = 0
    lexical_only = 0
    batch = 0
    for y in years:
        ydir = dest / y
        if not ydir.exists():
            continue
        for p in _iter_files(ydir, {".json"}, max_bytes=200_000):
            if not p.name.upper().startswith("GHSA-"):
                continue
            rel = str(p.relative_to(dest))
            try:
                raw = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            c_hash = versioned_hash(raw)
            if store.document_unchanged("ghsa-advisories", rel, c_hash):
                continue
            try:
                data = json.loads(raw)
            except Exception:
                continue
            parsed = parse_ghsa_json(data, rel)
            if not parsed:
                continue
            should_embed = bool(parsed.get("is_high_signal"))
            store.upsert_document(
                source="ghsa-advisories",
                category=parsed["category"],
                rel_path=rel,
                title=parsed["title"],
                url=parsed["url"],
                tags=parsed["tags"],
                cves=parsed["cves"],
                full_text=parsed["full_text"],
                sections_with_chunks=parsed["sections"],
                cve_entries=parsed["cve_entries"],
                package_entries=parsed.get("package_entries"),
                content_hash=c_hash,
                embed_chunks=should_embed,
            )
            total += 1
            if should_embed:
                high_sig += 1
            else:
                lexical_only += 1
            batch += 1
            if batch >= 400:
                store.conn.commit()
                batch = 0
    if batch:
        store.conn.commit()
    log(
        f"ghsa-advisories: indexed {total} package advisories 2022-{end_year} "
        f"(vector-queued={high_sig}, lexical-only={lexical_only}, rev {rev})"
    )
    return rev


def ingest_semgrep_rules(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "semgrep-rules"
    langs = ["javascript", "typescript", "python", "go", "java", "php", "ruby", "csharp", "rust", "solidity", "generic"]
    rev = _git_sync("https://github.com/semgrep/semgrep-rules.git", dest, sparse_paths=langs)
    total = 0
    batch = 0
    for lang in langs:
        ldir = dest / lang
        if not ldir.exists():
            continue
        for p in _iter_files(ldir, {".yml", ".yaml"}, max_bytes=120_000):
            if p.name.endswith(".test.yaml") or p.name.endswith(".test.yml"):
                continue
            rel = str(p.relative_to(dest))
            try:
                raw = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            c_hash = versioned_hash(raw)
            if store.document_unchanged("semgrep-rules", rel, c_hash):
                continue
            parsed = parse_semgrep_yaml(raw, rel)
            if not parsed:
                continue
            store.upsert_document(
                source="semgrep-rules",
                category=parsed["category"],
                rel_path=rel,
                title=parsed["title"],
                url=parsed["url"],
                tags=parsed["tags"],
                cves=parsed["cves"],
                full_text=parsed["full_text"],
                sections_with_chunks=parsed["sections"],
                cve_entries=parsed["cve_entries"],
                content_hash=c_hash,
            )
            total += 1
            batch += 1
            if batch >= 300:
                store.conn.commit()
                batch = 0
    if batch:
        store.conn.commit()
    log(f"semgrep-rules: indexed {total} whitebox security rules (rev {rev})")
    return rev


def ingest_web_research(store: KnowledgeStore, src_dir: Path) -> str:
    repos = [
        ("pentesterland", "https://github.com/pentesterland/pentesterland.github.io.git", "PentesterLand Writeups", "writeups", ["bug-bounty", "writeups", "web-research"]),
        ("client-side-pp", "https://github.com/BlackFan/client-side-prototype-pollution.git", "Client-Side Prototype Pollution", "web", ["prototype-pollution", "dom-xss", "web-research"]),
        ("blind-ssrf-chains", "https://github.com/assetnote/blind-ssrf-chains.git", "Assetnote Blind SSRF Chains", "web", ["ssrf", "assetnote", "web-research"]),
        ("orangetw-web", "https://github.com/orangetw/My-CTF-Web-Challenges.git", "Orange Tsai Web Research", "web", ["parser-differential", "web-research"]),
        ("bug-bounty-reference", "https://github.com/ngalongc/bug-bounty-reference.git", "Bug Bounty Reference", "writeups", ["bug-bounty", "writeups", "web-research"]),
        ("portswigger-smuggler", "https://github.com/PortSwigger/http-request-smuggler.git", "PortSwigger HTTP Request Smuggler", "web", ["portswigger", "request-smuggling", "desync"]),
        ("portswigger-param-miner", "https://github.com/PortSwigger/param-miner.git", "PortSwigger Param Miner", "web", ["portswigger", "cache-poisoning", "unkeyed"]),
        ("portswigger-turbo-intruder", "https://github.com/PortSwigger/turbo-intruder.git", "PortSwigger Turbo Intruder", "web", ["portswigger", "race-condition", "single-packet"]),
    ]
    revs = []
    total = 0
    seen: set[str] = set()
    all_ok = True
    for folder, url, label, cat_ov, tags in repos:
        dest = src_dir / folder
        try:
            rev = _git_sync(url, dest)
            revs.append(f"{folder}:{rev}")
            total += _ingest_markdown_tree(
                store,
                source="web-research",
                root=dest,
                root_label=label,
                url_base=url.removesuffix(".git") + "/blob/master",
                prefix_rel=folder,
                category_override=cat_ov,
                extra_tags=tags,
                skip_link_farms=True,
                seen_rel_paths=seen,
            )
        except Exception as e:
            all_ok = False
            if store.conn.in_transaction:
                store.conn.rollback()
            log(f"web-research ({folder}) warning: {e}")
    pruned = store.prune_missing_source_docs("web-research", seen) if all_ok else 0
    log(f"web-research: indexed {total} new/updated docs, pruned {pruned} ({', '.join(revs)})")
    return ",".join(revs)


def ingest_mobile_security(store: KnowledgeStore, src_dir: Path) -> str:
    md_repos = [
        ("owasp-maswe", "https://github.com/OWASP/maswe.git", "OWASP MASWE", ["mobile", "owasp", "maswe", "android", "ios"], ["weaknesses"], False),
        ("android-reports", "https://github.com/B3nac/Android-Reports-and-Resources.git", "Android Bounty Reports", ["mobile", "android", "bug-bounty", "deeplink"], None, True),
    ]
    revs = []
    total = 0
    seen: set[str] = set()
    all_ok = True
    for folder, url, label, tags, sparse, skip_farms in md_repos:
        dest = src_dir / folder
        try:
            rev = _git_sync(url, dest, sparse_paths=sparse)
            revs.append(f"{folder}:{rev}")
            root_dir = dest / sparse[0] if (sparse and (dest / sparse[0]).exists()) else dest
            total += _ingest_markdown_tree(
                store,
                source="mobile-security",
                root=root_dir,
                root_label=label,
                url_base=url.removesuffix(".git") + "/blob/main" + (f"/{sparse[0]}" if sparse else ""),
                prefix_rel=folder,
                category_override="mobile",
                extra_tags=tags,
                skip_link_farms=skip_farms,
                seen_rel_paths=seen,
            )
        except Exception as e:
            all_ok = False
            if store.conn.in_transaction:
                store.conn.rollback()
            log(f"mobile-security ({folder}) warning: {e}")

    # Optiv mobile Nuclei YAML templates
    optiv_dest = src_dir / "optiv-mobile-nuclei"
    try:
        rev = _git_sync("https://github.com/optiv/mobile-nuclei-templates.git", optiv_dest)
        revs.append(f"optiv-mobile-nuclei:{rev}")
        batch = 0
        for p in _iter_files(optiv_dest, {".yaml", ".yml"}, max_bytes=120_000):
            rel = "optiv-mobile-nuclei/" + str(p.relative_to(optiv_dest))
            raw = p.read_text(encoding="utf-8", errors="ignore")
            c_hash = versioned_hash(raw)
            if store.document_unchanged("mobile-security", rel, c_hash):
                seen.add(rel)
                continue
            parsed = parse_nuclei_yaml(raw, rel)
            if not parsed:
                continue
            seen.add(rel)
            store.upsert_document(
                source="mobile-security",
                category="mobile",
                rel_path=rel,
                title=parsed["title"],
                url="https://github.com/optiv/mobile-nuclei-templates/blob/main/" + str(p.relative_to(optiv_dest)),
                tags=list(dict.fromkeys(["mobile", "nuclei", *parsed["tags"]])),
                cves=parsed["cves"],
                full_text=parsed["full_text"],
                sections_with_chunks=parsed["sections"],
                cve_entries=parsed["cve_entries"],
                content_hash=c_hash,
            )
            total += 1
            batch += 1
            if batch >= 200:
                store.conn.commit()
                batch = 0
        if batch:
            store.conn.commit()
    except Exception as e:
        all_ok = False
        if store.conn.in_transaction:
            store.conn.rollback()
        log(f"mobile-security (optiv-mobile-nuclei) warning: {e}")

    pruned = store.prune_missing_source_docs("mobile-security", seen) if all_ok else 0
    log(f"mobile-security: indexed {total} new/updated docs, pruned {pruned} ({', '.join(revs)})")
    return ",".join(revs)


class _HTMLToMarkdownParser(HTMLParser):
    """Lightweight stdlib HTML-to-Markdown converter skipping chrome tags."""

    _SKIP_TAGS = {"script", "style", "noscript", "svg", "nav", "header", "footer", "aside", "form"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self._in_pre = False
        self._in_code = False
        self._in_heading = 0
        self._title_parts: list[str] = []
        self._h1_parts: list[str] = []
        self._out: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if t == "title":
            self._in_title = True
        elif t in ("h1", "h2", "h3", "h4"):
            lvl = int(t[1])
            self._in_heading = lvl
            self._out.append(f"\n\n{'#' * lvl} ")
        elif t == "p":
            self._out.append("\n\n")
        elif t == "br":
            self._out.append("\n")
        elif t == "li":
            self._out.append("\n- ")
        elif t == "pre":
            self._in_pre = True
            self._out.append("\n\n```\n")
        elif t == "code":
            self._in_code = True
            if not self._in_pre:
                self._out.append("`")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth:
            return
        if t == "title":
            self._in_title = False
        elif t in ("h1", "h2", "h3", "h4"):
            self._in_heading = 0
            self._out.append("\n\n")
        elif t == "p":
            self._out.append("\n\n")
        elif t == "pre":
            self._in_pre = False
            self._out.append("\n```\n\n")
        elif t == "code":
            if self._in_code and not self._in_pre:
                self._out.append("`")
            self._in_code = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
            return
        if self._skip_depth:
            return
        if self._in_heading == 1:
            self._h1_parts.append(data)
        if self._in_pre:
            self._out.append(data)
        else:
            collapsed = re.sub(r"[ \t\r\n]+", " ", data)
            if collapsed:
                self._out.append(collapsed)


def html_to_markdown(raw_html: str) -> tuple[str, str]:
    """Extract (title, clean_markdown) from static HTML without external dependencies."""
    parser = _HTMLToMarkdownParser()
    parser.feed(raw_html or "")
    parser.close()
    raw_md = "".join(parser._out)
    lines = [ln.rstrip() for ln in raw_md.splitlines()]
    md = "\n".join(lines)
    md = re.sub(r"\n{3,}", "\n\n", md).strip()
    if md.count("```") % 2 == 1:
        md += "\n```"
    title = ("".join(parser._h1_parts).strip() or "".join(parser._title_parts).strip())
    title = re.sub(r"\s+", " ", _html.unescape(title)).strip()[:200]
    return title, md


def parse_rfc_xml_to_markdown(raw_xml: str, rfc_num: str) -> tuple[str, str]:
    """Convert an IETF RFC v3 XML document into structured Markdown sections."""
    root = ET.fromstring(raw_xml)
    title_el = root.find(".//front/title")
    doc_title = re.sub(r"\s+", " ", "".join(title_el.itertext())).strip() if title_el is not None else f"RFC {rfc_num}"
    lines: list[str] = [f"# RFC {rfc_num}: {doc_title}", ""]

    def _walk_section(sec: ET.Element, depth: int) -> None:
        pn = (sec.attrib.get("pn") or "").strip()
        sec_num = pn.split("-", 1)[1] if pn.startswith("section-") else ""
        name_el = sec.find("name")
        heading = re.sub(r"\s+", " ", "".join(name_el.itertext())).strip() if name_el is not None else ""
        if not heading:
            heading = re.sub(r"\s+", " ", str(sec.attrib.get("title") or "")).strip()
        if heading:
            lvl = min(4, max(2, depth))
            prefix = f"{sec_num} " if sec_num else ""
            lines.append(f"{'#' * lvl} {prefix}{heading}")
            lines.append("")
        for child in sec:
            tag = child.tag.split("}")[-1].lower()
            if tag == "t":
                txt = re.sub(r"\s+", " ", "".join(child.itertext())).strip()
                if txt:
                    lines.append(txt)
                    lines.append("")
            elif tag in ("ul", "ol"):
                for li in child.findall("li"):
                    li_txt = re.sub(r"\s+", " ", "".join(li.itertext())).strip()
                    if li_txt:
                        lines.append(f"- {li_txt}")
                lines.append("")
            elif tag == "dl":
                cur_term = ""
                for sub in child:
                    stag = sub.tag.split("}")[-1].lower()
                    stxt = re.sub(r"\s+", " ", "".join(sub.itertext())).strip()
                    if stag == "dt":
                        cur_term = stxt
                    elif stag == "dd" and stxt:
                        if cur_term:
                            lines.append(f"- **{cur_term}**: {stxt}")
                        else:
                            lines.append(f"- {stxt}")
                lines.append("")
            elif tag == "figure":
                fig_name = child.find("name")
                caption = re.sub(r"\s+", " ", "".join(fig_name.itertext())).strip() if fig_name is not None else ""
                if caption:
                    lines.append(f"*{caption}*")
                    lines.append("")
                for sub in child:
                    stag = sub.tag.split("}")[-1].lower()
                    if stag in ("sourcecode", "artwork"):
                        art = ("".join(sub.itertext())).strip("\n")
                        if art.strip():
                            lines.append("```")
                            lines.append(art)
                            lines.append("```")
                            lines.append("")
            elif tag in ("sourcecode", "artwork"):
                art = ("".join(child.itertext())).strip("\n")
                if art.strip():
                    lines.append("```")
                    lines.append(art)
                    lines.append("```")
                    lines.append("")
            elif tag == "section":
                _walk_section(child, depth + 1)

    middle = root.find("middle")
    if middle is not None:
        for top_sec in middle.findall("section"):
            _walk_section(top_sec, 2)
    return f"RFC {rfc_num}: {doc_title}"[:200], re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def parse_rfc_text_to_markdown(raw_txt: str, rfc_num: str) -> tuple[str, str]:
    """Fallback RFC plain-text normalizer stripping form feeds and page headers."""
    cleaned = re.sub(r"\x0c", "\n", raw_txt)
    cleaned = re.sub(r"(?m)^(?:RFC\s+\d+.*|.*\[Page\s+\d+\]\s*)$", "", cleaned)
    cleaned = re.sub(r"(?m)^(\d+(?:\.\d+)*)\.\s+([A-Z].+)$", r"## \1 \2", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return f"RFC {rfc_num}", f"# RFC {rfc_num}\n\n{cleaned}"


def ingest_epss(store: KnowledgeStore, src_dir: Path) -> str:
    url = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    with httpx.Client(follow_redirects=True, timeout=60.0) as client:
        resp = client.get(url, headers={"User-Agent": "ArtexV2-secrag/1.0"})
        resp.raise_for_status()
        raw_bytes = gzip.decompress(resp.content)

    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    model_version = ""
    score_date = ""
    start_idx = 0
    if lines and lines[0].startswith("#"):
        meta_line = lines[0].lstrip("#").strip()
        for part in meta_line.split(","):
            if part.startswith("model_version:"):
                model_version = part.split(":", 1)[1].strip()
            elif part.startswith("score_date:"):
                score_date = part.split(":", 1)[1].strip()[:10]
        start_idx = 1

    reader = csv.DictReader(lines[start_idx:])
    rows: list[tuple[str, float, float, str, str]] = []
    for rec in reader:
        cve = str(rec.get("cve") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        try:
            epss = float(rec["epss"])
            pct = float(rec["percentile"])
        except (KeyError, TypeError, ValueError):
            continue
        rows.append((cve, epss, pct, model_version, score_date))
    inserted = store.upsert_epss_rows(rows)
    rev = f"{model_version or 'unknown'}:{score_date or 'unknown'}"
    log(f"epss: indexed {inserted:,} CVE EPSS scores ({rev})")
    return rev


def ingest_osv_advisories(store: KnowledgeStore, src_dir: Path) -> str:
    ecosystems = ("PyPI", "Go", "Packagist", "crates.io")
    total = 0
    seen: set[str] = set()
    all_ok = True
    revs: list[str] = []
    batch = 0

    with httpx.Client(follow_redirects=True, timeout=120.0) as client:
        for eco in ecosystems:
            eco_q = urllib.parse.quote(eco, safe="")
            url = f"https://osv-vulnerabilities.storage.googleapis.com/{eco_q}/all.zip"
            try:
                resp = client.get(url, headers={"User-Agent": "ArtexV2-secrag/1.0"})
                resp.raise_for_status()
                zf = zipfile.ZipFile(io.BytesIO(resp.content))
            except Exception as e:
                all_ok = False
                log(f"osv-advisories ({eco}) warning: {e}")
                continue

            eco_count = 0
            for name in zf.namelist():
                if not name.endswith(".json"):
                    continue
                base = Path(name).name.upper()
                if base.startswith("MAL-") or base.startswith("GHSA-"):
                    continue
                try:
                    raw = zf.read(name).decode("utf-8", errors="ignore")
                except Exception:
                    continue
                rel = f"{eco}/{name}"
                c_hash = versioned_hash(raw)
                if store.document_unchanged("osv-advisories", rel, c_hash):
                    seen.add(rel)
                    continue
                try:
                    data = json.loads(raw)
                except Exception:
                    continue
                parsed = parse_osv_json(data, rel)
                if not parsed:
                    continue
                seen.add(rel)
                store.upsert_document(
                    source="osv-advisories",
                    category="cve",
                    rel_path=rel,
                    title=parsed["title"],
                    url=parsed["url"],
                    tags=parsed["tags"],
                    cves=parsed["cves"],
                    full_text=parsed["full_text"],
                    sections_with_chunks=parsed["sections"],
                    cve_entries=parsed["cve_entries"],
                    package_entries=parsed.get("package_entries"),
                    content_hash=c_hash,
                    embed_chunks=False,
                )
                total += 1
                eco_count += 1
                batch += 1
                if batch >= 500:
                    store.conn.commit()
                    batch = 0
            revs.append(f"{eco}:{eco_count}")
            if batch:
                store.conn.commit()
                batch = 0

    if batch:
        store.conn.commit()
    pruned = store.prune_missing_source_docs("osv-advisories", seen) if all_ok else 0
    log(f"osv-advisories: indexed {total} new/updated advisories, pruned {pruned} ({', '.join(revs)})")
    return ",".join(revs)


def ingest_api_security(store: KnowledgeStore, src_dir: Path) -> str:
    repos: list[tuple[str, str, str, Optional[str], list[str]]] = [
        ("owasp-api-testing", "https://github.com/OWASP/www-project-api-security-testing-framework.git", "OWASP API Testing Framework", "main", ["api", "owasp", "testing"]),
        ("inql", "https://github.com/doyensec/inql.git", "InQL GraphQL Security", "master", ["api", "graphql"]),
        ("graphql-cop", "https://github.com/dolevf/graphql-cop.git", "GraphQL Cop Audits", "main", ["api", "graphql"]),
        ("grpc-pentest", "https://github.com/nxenon/grpc-pentest-suite.git", "gRPC Pentest Suite", "main", ["api", "grpc"]),
        ("api-checklist", "https://github.com/shieldfy/API-Security-Checklist.git", "API Security Checklist", "master", ["api", "checklist"]),
    ]
    revs: list[str] = []
    total = 0
    seen: set[str] = set()
    all_ok = True
    for folder, url, label, branch, tags in repos:
        dest = src_dir / "api-security" / folder
        try:
            rev = _git_sync(url, dest)
            revs.append(f"{folder}:{rev}")
            total += _ingest_markdown_tree(
                store,
                source="api-security",
                root=dest,
                root_label=label,
                url_base=f"{url.removesuffix('.git')}/blob/{branch}",
                prefix_rel=folder,
                category_override="api",
                extra_tags=tags,
                skip_link_farms=True,
                seen_rel_paths=seen,
            )
        except Exception as e:
            all_ok = False
            if store.conn.in_transaction:
                store.conn.rollback()
            log(f"api-security ({folder}) warning: {e}")
    pruned = store.prune_missing_source_docs("api-security", seen) if all_ok else 0
    log(f"api-security: indexed {total} new/updated docs, pruned {pruned} ({', '.join(revs)})")
    return ",".join(revs)


def ingest_oauth_auth(store: KnowledgeStore, src_dir: Path) -> str:
    rfcs = ("9700", "9449", "8725", "9126", "7636")
    revs: list[str] = []
    total = 0
    seen: set[str] = set()
    all_ok = True

    with httpx.Client(follow_redirects=True, timeout=30.0) as client:
        for num in rfcs:
            rel = f"ietf/rfc{num}.md"
            try:
                resp = client.get(f"https://www.rfc-editor.org/rfc/rfc{num}.xml", headers={"User-Agent": "ArtexV2-secrag/1.0"})
                if resp.status_code == 200 and resp.text.lstrip().startswith("<"):
                    raw_src = resp.text
                    seen.add(rel)
                    c_hash = versioned_hash(raw_src)
                    if store.document_unchanged("oauth-auth", rel, c_hash):
                        continue
                    title, md = parse_rfc_xml_to_markdown(raw_src, num)
                else:
                    txt_resp = client.get(f"https://www.rfc-editor.org/rfc/rfc{num}.txt", headers={"User-Agent": "ArtexV2-secrag/1.0"})
                    txt_resp.raise_for_status()
                    raw_src = txt_resp.text
                    seen.add(rel)
                    c_hash = versioned_hash(raw_src)
                    if store.document_unchanged("oauth-auth", rel, c_hash):
                        continue
                    title, md = parse_rfc_text_to_markdown(raw_src, num)
                sections = chunk_markdown(md, doc_title=title, root_breadcrumb=f"IETF > {title}", min_body_chars=60)
                if not sections:
                    continue
                store.upsert_document(
                    source="oauth-auth",
                    category="api",
                    rel_path=rel,
                    title=title,
                    url=f"https://www.rfc-editor.org/rfc/rfc{num}",
                    tags=["oauth-auth", "api", "oauth", "auth", "rfc", f"rfc{num}"],
                    cves=[],
                    full_text=md[:120_000],
                    sections_with_chunks=sections,
                    content_hash=c_hash,
                    embed_chunks=True,
                )
                total += 1
            except Exception as e:
                all_ok = False
                log(f"oauth-auth (rfc{num}) warning: {e}")
        store.conn.commit()
    revs.append("ietf-rfcs:5")

    repos = [
        ("jwt-tool-wiki", "https://github.com/ticarpi/jwt_tool.wiki.git", "JWT Tool Playbooks", "master", ["oauth-auth", "jwt"]),
        ("saml-raider", "https://github.com/CompassSecurity/SAMLRaider.git", "SAML Raider Attacks", "master", ["oauth-auth", "saml"]),
        ("roadtools", "https://github.com/dirkjanm/ROADtools.git", "ROADtools Entra ID Auth", "master", ["oauth-auth", "entra-id", "oauth"]),
        ("auth0-detections", "https://github.com/auth0/auth0-customer-detections.git", "Auth0 Security Patterns", "main", ["oauth-auth", "auth0", "oidc"]),
    ]
    for folder, url, label, branch, tags in repos:
        dest = src_dir / "oauth-auth" / folder
        try:
            rev = _git_sync(url, dest)
            revs.append(f"{folder}:{rev}")
            total += _ingest_markdown_tree(
                store,
                source="oauth-auth",
                root=dest,
                root_label=label,
                url_base=f"{url.removesuffix('.git')}/blob/{branch}",
                prefix_rel=folder,
                category_override="api",
                extra_tags=tags,
                skip_link_farms=True,
                seen_rel_paths=seen,
            )
        except Exception as e:
            all_ok = False
            if store.conn.in_transaction:
                store.conn.rollback()
            log(f"oauth-auth ({folder}) warning: {e}")

    pruned = store.prune_missing_source_docs("oauth-auth", seen) if all_ok else 0
    log(f"oauth-auth: indexed {total} new/updated docs, pruned {pruned} ({', '.join(revs)})")
    return ",".join(revs)


def _ingest_sitemap_research(
    store: KnowledgeStore,
    *,
    source: str,
    sitemap_url: str,
    url_prefix: str,
    root_label: str,
    tags: list[str],
    skip_exact: set[str] = frozenset(),
    min_body_chars: int = 800,
    delay_sec: float = 0.25,
) -> str:
    """Shared sitemap HTML-to-Markdown ingester for research blogs (Assetnote, PortSwigger)."""
    total = 0
    seen: set[str] = set()
    all_ok = True
    batch = 0

    with httpx.Client(follow_redirects=True, timeout=30.0) as client:
        sm_resp = client.get(sitemap_url, headers={"User-Agent": "ArtexV2-secrag/1.0"})
        sm_resp.raise_for_status()
        urls = [
            u.strip()
            for u in re.findall(r"<loc>([^<]+)</loc>", sm_resp.text)
            if u.strip().startswith(url_prefix)
            and u.strip().rstrip("/") != url_prefix.rstrip("/")
            and u.strip() not in skip_exact
        ]
        urls = list(dict.fromkeys(urls))

        for url in urls:
            slug = url.removeprefix(url_prefix).strip("/")
            if not slug or slug in ("rss", "articles") or slug.startswith(("author/", "tag/", "rss/", "articles/")):
                continue
            rel = f"{slug}.md"
            try:
                if delay_sec > 0:
                    time.sleep(delay_sec)
                resp = client.get(url, headers={"User-Agent": "ArtexV2-secrag/1.0"})
                if resp.status_code == 404:
                    continue
                resp.raise_for_status()
                title, md = html_to_markdown(resp.text)
            except Exception as e:
                all_ok = False
                log(f"{source} ({slug}) warning: {e}")
                continue

            if len(md) < min_body_chars or is_non_english_text(md):
                continue
            seen.add(rel)
            c_hash = versioned_hash(md)
            if store.document_unchanged(source, rel, c_hash):
                continue

            doc_title = title or slug.replace("-", " ").title()
            full_md = f"# {doc_title}\n\nSource URL: {url}\n\n{md}" if not md.startswith("# ") else f"{md}\n\nSource URL: {url}"
            sections = chunk_markdown(
                full_md,
                doc_title=doc_title,
                root_breadcrumb=f"{root_label} > {doc_title}",
                min_body_chars=60,
            )
            if not sections:
                continue
            cat = infer_category_from_path(source, f"{slug} {doc_title}")
            cves = extract_cves(full_md)
            mitre = extract_mitre_ids(full_md)
            store.upsert_document(
                source=source,
                category=cat,
                rel_path=rel,
                title=doc_title,
                url=url,
                tags=list(dict.fromkeys([source, cat, *tags, *mitre])),
                cves=cves,
                full_text=full_md[:120_000],
                sections_with_chunks=sections,
                content_hash=c_hash,
                embed_chunks=True,
            )
            total += 1
            batch += 1
            if batch >= 50:
                store.conn.commit()
                batch = 0
        if batch:
            store.conn.commit()

    pruned = store.prune_missing_source_docs(source, seen) if all_ok else 0
    rev = f"urls:{len(seen)}"
    log(f"{source}: indexed {total} new/updated docs, pruned {pruned} ({rev})")
    return rev


def ingest_assetnote_research(store: KnowledgeStore, src_dir: Path) -> str:
    return _ingest_sitemap_research(
        store,
        source="assetnote-research",
        sitemap_url="https://www.slcyber.io/sitemap.xml",
        url_prefix="https://www.slcyber.io/research/",
        root_label="Assetnote / Searchlight Research",
        tags=["assetnote", "research", "web", "bounty"],
    )


def ingest_portswigger_research(store: KnowledgeStore, src_dir: Path) -> str:
    return _ingest_sitemap_research(
        store,
        source="portswigger-research",
        sitemap_url="https://portswigger.net/sitemap.xml",
        url_prefix="https://portswigger.net/research/",
        root_label="PortSwigger Research",
        tags=["portswigger", "research", "web", "bounty"],
        skip_exact={"https://portswigger.net/research/rss", "https://portswigger.net/research/articles"},
    )


_BUGHUNTER_API_SKILLS = {
    "hunt-graphql",
    "hunt-grpc",
    "hunt-shadow-api",
    "hunt-spa-api",
    "hunt-fintech-graphql",
    "hunt-idor",
}
_BUGHUNTER_CLOUD_SKILLS = {"hunt-k8s"}
_BUGHUNTER_WRITEUP_SKILLS = {"triage-validation", "evidence-hygiene", "bb-methodology"}


def _bughunter_category(skill_name: str, rel: str) -> str:
    if skill_name in _BUGHUNTER_API_SKILLS:
        return "api"
    if skill_name in _BUGHUNTER_CLOUD_SKILLS:
        return "cloud"
    if skill_name in _BUGHUNTER_WRITEUP_SKILLS:
        return "writeups"
    if skill_name.startswith("hunt-"):
        return "web"
    return infer_category_from_path("bughunter-playbooks", rel)


def _ingest_bughunter_dir(store: KnowledgeStore, skills_dir: Path) -> tuple[int, int]:
    """Ingest eligible hunt-* and methodology/hygiene skills from Claude-BugHunter (CC-BY-4.0)."""
    if not skills_dir.is_dir():
        return 0, 0

    added = 0
    batch_dirty = 0
    seen: set[str] = set()

    for skill_dir in sorted(p for p in skills_dir.iterdir() if p.is_dir()):
        sname = skill_dir.name
        if not (sname.startswith("hunt-") or sname in _BUGHUNTER_WRITEUP_SKILLS):
            continue

        md_files: list[Path] = []
        main_md = skill_dir / "SKILL.md"
        if main_md.is_file():
            md_files.append(main_md)
        refs_dir = skill_dir / "references"
        if refs_dir.is_dir():
            md_files.extend(
                sorted(
                    p for p in refs_dir.rglob("*")
                    if p.is_file() and p.suffix.lower() in {".md", ".markdown"}
                )
            )

        for path in md_files:
            try:
                sz = path.stat().st_size
                if sz < 40 or sz > 512_000:
                    continue
                raw = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if len(raw.strip()) < 60:
                continue

            meta, body = strip_frontmatter(raw)
            if is_non_english_text(body):
                continue

            rel = path.relative_to(skills_dir).as_posix()
            seen.add(rel)

            cat = _bughunter_category(sname, rel)
            url = f"https://github.com/elementalsouls/Claude-BugHunter/blob/main/skills/{rel}"
            c_hash = versioned_hash(f"bughunter\0{url}\0{cat}\0{raw}")
            if store.document_unchanged("bughunter-playbooks", rel, c_hash):
                continue

            base_label = str(meta.get("title") or meta.get("name") or sname).replace("-", " ").replace("_", " ").strip()
            if base_label.lower().startswith("hunt "):
                topic = base_label[5:].strip().upper() if len(base_label[5:].strip()) <= 5 else base_label[5:].strip().title()
                title = f"BugHunter Playbook: {topic}"
            else:
                title = f"BugHunter Methodology: {base_label.title()}"
            if path.parent != skill_dir:
                ref_stem = path.stem.replace("-", " ").replace("_", " ").strip()
                title = f"{title} ({ref_stem})"[:200]
            else:
                title = title[:200]

            root_bc = f"Claude-BugHunter (CC-BY-4.0) > {title}"
            sections = chunk_markdown(raw, doc_title=title, root_breadcrumb=root_bc, min_body_chars=60)
            if not sections:
                continue

            cves = extract_cves(raw)
            mitre = extract_mitre_ids(raw)
            tags = list(dict.fromkeys(["bughunter-playbooks", "cc-by-4.0", "bounty", "playbook", cat, sname, *mitre]))

            store.upsert_document(
                source="bughunter-playbooks",
                category=cat,
                rel_path=rel,
                title=title,
                url=url,
                tags=tags,
                cves=cves,
                full_text=body[:120_000],
                sections_with_chunks=sections,
                content_hash=c_hash,
                embed_chunks=True,
            )
            added += 1
            batch_dirty += 1
            if batch_dirty >= 100:
                store.conn.commit()
                batch_dirty = 0

    if batch_dirty:
        store.conn.commit()
    pruned = store.prune_missing_source_docs("bughunter-playbooks", seen) if seen else 0
    return added, pruned


def ingest_bughunter_playbooks(store: KnowledgeStore, src_dir: Path) -> str:
    dest = src_dir / "claude-bughunter"
    rev = _git_sync("https://github.com/elementalsouls/Claude-BugHunter.git", dest, sparse_paths=["skills"])
    skills_dir = dest / "skills"
    if not skills_dir.is_dir():
        raise RuntimeError(f"bughunter-playbooks: missing skills directory in {dest}")
    added, pruned = _ingest_bughunter_dir(store, skills_dir)
    log(f"bughunter-playbooks: indexed {added} new/updated docs, pruned {pruned} (rev {rev})")
    return rev


INCREMENTAL_SOURCES: tuple[str, ...] = (
    "cisa-kev",
    "epss",
    "ghsa-advisories",
    "osv-advisories",
    "nuclei",
    "hackerone-disclosed",
    "cvelist-v5",
    "web-research",
    "assetnote-research",
    "mobile-security",
)

SOURCES: list[tuple[str, int, Callable[[KnowledgeStore, Path], str]]] = [
    # Phase 1 — Core Tactical Pack
    ("cisa-kev", 1, ingest_cisa_kev),
    ("epss", 1, ingest_epss),
    ("privesc-bins", 1, ingest_privesc_bins),
    ("mitre-attack", 1, ingest_mitre_attack),
    ("atomic-red-team", 1, ingest_atomic_red_team),
    ("payloads", 1, ingest_payloads),
    ("owasp", 1, ingest_owasp),
    ("hacktricks-cloud", 1, ingest_hacktricks_cloud),
    ("hacktricks", 1, ingest_hacktricks),
    ("nuclei", 1, ingest_nuclei),
    # Phase 2 — Deep Reference Pack (100% open, zero-gate)
    ("bugbounty-writeups", 2, ingest_bugbounty_writeups),
    ("sigma-rules", 2, ingest_sigma_rules),
    ("exploitdb", 2, ingest_exploitdb),
    ("poc-in-github", 2, ingest_poc_in_github),
    ("cvelist-v5", 2, ingest_cvelist_v5),
    # Phase 3 — Anti-Duplicate Bug Bounty, Research, Mobile, PoCs & Advisories (100% open, zero-gate)
    ("portswigger-labs", 3, ingest_portswigger_labs),
    ("bounty-methodology", 3, ingest_bounty_methodology),
    ("bughunter-playbooks", 3, ingest_bughunter_playbooks),
    ("web-research", 3, ingest_web_research),
    ("assetnote-research", 3, ingest_assetnote_research),
    ("api-security", 3, ingest_api_security),
    ("oauth-auth", 3, ingest_oauth_auth),
    ("mobile-security", 3, ingest_mobile_security),
    ("the-hacker-recipes", 3, ingest_the_hacker_recipes),
    ("hacking-the-cloud", 3, ingest_hacking_the_cloud),
    ("vulhub-pocs", 3, ingest_vulhub_pocs),
    ("metasploit-docs", 3, ingest_metasploit_docs),
    ("semgrep-rules", 3, ingest_semgrep_rules),
    ("hackerone-disclosed", 3, ingest_hackerone_disclosed),
    ("trickest-cve", 3, ingest_trickest_cve),
    ("ghsa-advisories", 3, ingest_ghsa_advisories),
    ("osv-advisories", 3, ingest_osv_advisories),
    # Phase 4 — Optional gated HF corpus (requires HF_TOKEN)
    ("primus-seed", 4, ingest_primus_seed),
    # Phase 5 — Explicit opt-in personal local fetch only (outside --all and --incremental)
    ("portswigger-research", 5, ingest_portswigger_research),
]


def run_embedding_pass(
    store: KnowledgeStore,
    batch_size: int = 512,
    checkpoint_every: int = 8192,
    *,
    source: Optional[str] = None,
    doc_ids: Optional[list[int]] = None,
) -> int:
    deleted_ids = store.get_deleted_vector_ids()
    if doc_ids is not None and not doc_ids:
        pending = 0
    else:
        conds = ["embedded = 0"]
        qparams: list = []
        if source:
            conds.append("source = ?")
            qparams.append(source)
        if doc_ids is not None:
            ph = ",".join("?" for _ in doc_ids)
            conds.append(f"doc_id IN ({ph})")
            qparams.extend(int(d) for d in doc_ids)
        pending = int(
            store.conn.execute(
                f"SELECT COUNT(*) FROM chunks WHERE {' AND '.join(conds)}",
                qparams,
            ).fetchone()[0]
        )
    if pending == 0 and not deleted_ids:
        log("All chunks are already embedded and vector index has no stale entries.")
        return 0

    vec_index = store.open_writable_vector_index()
    dirty_index = False

    if deleted_ids:
        present_deleted = [cid for cid in deleted_ids if cid in vec_index]
        if present_deleted:
            vec_index.remove(np.asarray(present_deleted, dtype=np.uint64))
            dirty_index = True
            log(f"Removed {len(present_deleted):,} stale/orphan vector(s) from USearch index.")
        if pending == 0:
            if dirty_index:
                store.save_vector_index_atomic(vec_index)
            store.clear_deleted_vector_ids(deleted_ids)
            return 0

    embedder = LocalEmbedder(prefer_mps=True)
    accel = "Apple MPS GPU" if embedder._ensure_mps() else "ONNX CPU"
    log(f"Embedding {pending:,} pending chunks using {embedder.model_name} ({accel}, f16)...")
    t0 = time.perf_counter()
    done = 0
    since_save = 0
    unsaved_ids: list[int] = []

    for batch in store.iter_unembedded_chunks(batch_size=batch_size, source=source, doc_ids=doc_ids):
        already_in: list[int] = []
        to_embed_ids: list[int] = []
        to_embed_texts: list[str] = []
        for cid, txt in batch:
            if cid in vec_index:
                already_in.append(cid)
            else:
                to_embed_ids.append(cid)
                to_embed_texts.append(txt)

        if already_in:
            # Already persisted in kb.usearch from an earlier interrupted checkpoint.
            store.mark_chunks_embedded(already_in)

        if not to_embed_ids:
            continue

        vecs = embedder.embed_documents(to_embed_texts, batch_size=64)
        vec_index.add(np.asarray(to_embed_ids, dtype=np.uint64), vecs.astype(np.float16))
        unsaved_ids.extend(to_embed_ids)
        done += len(to_embed_ids)
        since_save += len(to_embed_ids)
        dirty_index = True
        if since_save >= checkpoint_every:
            store.save_vector_index_atomic(vec_index)
            store.mark_chunks_embedded(unsaved_ids)
            unsaved_ids.clear()
            if deleted_ids:
                store.clear_deleted_vector_ids(deleted_ids)
                deleted_ids = []
            elapsed = max(0.1, time.perf_counter() - t0)
            log(f"  embedded {done:,}/{pending:,} ({done/elapsed:.1f} chunks/s) — checkpoint saved")
            since_save = 0

    if dirty_index or not store.vec_path.exists():
        store.save_vector_index_atomic(vec_index)
    if unsaved_ids:
        store.mark_chunks_embedded(unsaved_ids)
        unsaved_ids.clear()
    if deleted_ids:
        store.clear_deleted_vector_ids(deleted_ids)

    elapsed = max(0.1, time.perf_counter() - t0)
    log(f"Embedding complete: {done:,} chunks in {elapsed:.1f}s ({done/elapsed:.1f} chunks/s)")
    return done


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest & index ArtexV2 Cybersecurity Knowledge Base")
    parser.add_argument("--data-dir", default=None, help="Target data directory (default: data/secrag)")
    parser.add_argument("--phase", type=int, choices=[1, 2, 3, 4, 5], default=None, help="Ingest only Phase 1, 2, 3, 4, or 5 sources")
    parser.add_argument("--all", action="store_true", help="Ingest all open zero-gate sources (Phases 1, 2, and 3)")
    parser.add_argument("--incremental", action="store_true", help="Refresh live advisory/research feeds only and embed delta chunks")
    parser.add_argument("--source", action="append", default=[], help="Ingest specific source(s) by name")
    parser.add_argument("--skip-embed", action="store_true", help="Only populate SQLite + FTS5; skip vector embedding pass")
    parser.add_argument("--embed-only", action="store_true", help="Run vector embedding pass on pending chunks without fetching sources")
    parser.add_argument("--prune-sources", action="store_true", help="Delete cloned git repositories in _sources/ after indexing")
    parser.add_argument("--ensure-schema", action="store_true", help="Apply lightweight schema migrations (advisory_packages, cve_epss, deleted_vectors, chunks_fts_vocab) and exit")
    parser.add_argument("--backfill-packages", action="store_true", help="Populate advisory_packages offline from existing ghsa-advisories documents")
    parser.add_argument("--add-playbook", default=None, help="Validate and ingest a single sanitized Markdown playbook into source=artex-playbooks")
    parser.add_argument("--add-playbooks-batch", default=None, help="JSON manifest path for batch ingestion into source=artex-playbooks")
    parser.add_argument("--delete-playbook", default=None, help="Delete one playbook by rel_path from source=artex-playbooks")
    parser.add_argument("--list-playbooks", action="store_true", help="Print JSON list of indexed playbooks in source=artex-playbooks")
    parser.add_argument("--playbook-title", default="", help="Title for --add-playbook")
    parser.add_argument("--playbook-category", default="writeups", help="Category for --add-playbook (default: writeups)")
    parser.add_argument("--playbook-rel-path", default="", help="Stable relative filename for --add-playbook (e.g. finding-123.md)")
    parser.add_argument("--playbook-tags", default="", help="Comma-separated tags for --add-playbook")
    parser.add_argument("--batch-size", type=int, default=512, help="SQLite fetch batch size (default: 512)")
    parser.add_argument("--lock-timeout", type=float, default=0.0, help="Seconds to wait for .ingest.lock (0 = wait indefinitely; exits 3 if busy)")
    parser.add_argument("--compact-full-text", action="store_true", help="Clear redundant documents.full_text for rows that have sections")
    parser.add_argument("--compact", action="store_true", help="Losslessly compact SQLite storage (zlib compression, deduplication, contentless FTS5, WITHOUT ROWID, VACUUM)")
    parser.add_argument("--vacuum", action="store_true", help="Compact SQLite database (VACUUM + WAL checkpoint) after indexing")
    parser.add_argument("--stats", action="store_true", help="Print current DB stats and exit")
    args = parser.parse_args()

    want_sources = {s.strip().lower() for s in args.source if s.strip()}
    if want_sources:
        valid_sources = {name for name, _, _ in SOURCES}
        unknown = sorted(want_sources - valid_sources)
        if unknown:
            parser.error(
                f"Unknown --source value(s): {', '.join(unknown)}. "
                f"Valid sources: {', '.join(sorted(valid_sources))}"
            )

    is_playbook_cli = bool(
        args.add_playbook
        or args.add_playbooks_batch
        or args.delete_playbook
        or args.list_playbooks
    )
    global _LOG_TO_STDERR
    _LOG_TO_STDERR = is_playbook_cli

    data_dir = resolve_data_dir(args.data_dir)
    read_only = bool(
        (args.stats or args.list_playbooks)
        and not args.ensure_schema
        and not args.backfill_packages
        and not args.compact_full_text
        and not args.compact
        and not args.add_playbook
        and not args.add_playbooks_batch
        and not args.delete_playbook
    )
    lock_cm = contextlib.nullcontext() if read_only else _ingest_file_lock(data_dir, timeout_sec=args.lock_timeout)
    try:
        with lock_cm:
            _run_main_locked(args, data_dir, read_only, want_sources)
    except _IngestLockBusyError as exc:
        print(json.dumps({"ok": False, "code": "busy", "error": str(exc)}), file=sys.stderr, flush=True)
        sys.exit(3)


def _run_main_locked(args: argparse.Namespace, data_dir: Path, read_only: bool, want_sources: set[str]) -> None:
    if True:
        store = KnowledgeStore(data_dir=data_dir, read_only=read_only)
        # Prefix with underscore so `go test ./...` at the repo root never walks cloned repos.
        src_dir = data_dir / "_sources"

        try:
            if args.list_playbooks:
                print(json.dumps({"ok": True, "items": list_playbooks(store)}), flush=True)
                return
            if args.delete_playbook:
                res = delete_playbook(store, args.delete_playbook)
                if not args.skip_embed and res.get("removed_vectors", 0) > 0:
                    run_embedding_pass(store, batch_size=args.batch_size, doc_ids=[])
                print(json.dumps({"ok": True, **res}), flush=True)
                return
            if args.add_playbooks_batch:
                manifest_path = Path(args.add_playbooks_batch)
                items = json.loads(manifest_path.read_text(encoding="utf-8"))
                results: list[dict] = []
                changed_doc_ids: list[int] = []
                for idx_item, item in enumerate(items):
                    rel_item = str(item.get("rel_path") or f"item-{idx_item}.md")
                    tags = item.get("tags") or []
                    if isinstance(tags, str):
                        tags = [t.strip() for t in tags.split(",") if t.strip()]
                    try:
                        r = ingest_playbook_file(
                            store,
                            Path(item["path"]),
                            title=str(item.get("title") or ""),
                            category=str(item.get("category") or "writeups"),
                            tags=tags,
                            rel_path=rel_item,
                        )
                        results.append({"ok": True, **r})
                        doc_id = int(r["doc_id"])
                        if not r.get("unchanged") or store.conn.execute(
                            "SELECT 1 FROM chunks WHERE doc_id = ? AND embedded = 0 LIMIT 1", (doc_id,)
                        ).fetchone() is not None:
                            changed_doc_ids.append(doc_id)
                    except (PlaybookValidationError, FileNotFoundError, OSError, KeyError) as exc:
                        results.append({"ok": False, "rel_path": rel_item, "error": str(exc)})
                if not args.skip_embed and changed_doc_ids:
                    run_embedding_pass(store, batch_size=args.batch_size, doc_ids=changed_doc_ids)
                print(json.dumps({"ok": True, "results": results}), flush=True)
                return
            if args.add_playbook:
                tags = [t.strip() for t in (args.playbook_tags or "").split(",") if t.strip()]
                try:
                    res = ingest_playbook_file(
                        store,
                        Path(args.add_playbook),
                        title=args.playbook_title,
                        category=args.playbook_category,
                        tags=tags,
                        rel_path=args.playbook_rel_path,
                    )
                except (PlaybookValidationError, FileNotFoundError) as exc:
                    print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr, flush=True)
                    sys.exit(2)
                doc_id = int(res["doc_id"])
                needs_embed = not res.get("unchanged") or (
                    store.conn.execute(
                        "SELECT 1 FROM chunks WHERE doc_id = ? AND embedded = 0 LIMIT 1", (doc_id,)
                    ).fetchone()
                    is not None
                )
                if not args.skip_embed and needs_embed:
                    run_embedding_pass(store, batch_size=args.batch_size, doc_ids=[doc_id])
                print(json.dumps({"ok": True, **res}), flush=True)
                return
            if args.compact and not want_sources and not args.all and not args.incremental and args.phase is None and not args.embed_only and not args.backfill_packages:
                res = store.compact_storage(vacuum=True)
                log("Storage compaction complete: " + json.dumps(res))
                if args.stats:
                    print(json.dumps(store.stats(), indent=2))
                return
            if args.compact_full_text:
                cleared = store.compact_redundant_full_text()
                log(f"Cleared redundant full_text on {cleared:,} document(s).")
                if not want_sources and not args.all and not args.incremental and args.phase is None and not args.embed_only and not args.backfill_packages:
                    if args.vacuum:
                        store.conn.execute("VACUUM")
                        store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    if args.stats:
                        print(json.dumps(store.stats(), indent=2))
                    return
            if args.backfill_packages:
                added = store.backfill_advisory_packages()
                log(f"Backfilled {added:,} advisory_packages row(s) offline.")
                if not want_sources and not args.all and not args.incremental and args.phase is None and not args.embed_only:
                    if args.stats:
                        print(json.dumps(store.stats(), indent=2))
                    return
            if args.ensure_schema:
                log("Schema verified/updated cleanly.")
                return
            if args.stats:
                print(json.dumps(store.stats(), indent=2))
                return

            if not args.embed_only:
                src_dir.mkdir(parents=True, exist_ok=True)
                selected = []
                inc_set = set(INCREMENTAL_SOURCES)
                for name, phase, fn in SOURCES:
                    if want_sources:
                        if name in want_sources:
                            selected.append((name, phase, fn))
                    elif args.incremental:
                        if name in inc_set:
                            selected.append((name, phase, fn))
                    elif args.all:
                        if phase in (1, 2, 3):
                            selected.append((name, phase, fn))
                    elif args.phase is not None:
                        if phase == args.phase:
                            selected.append((name, phase, fn))
                    else:
                        if phase == 1:
                            selected.append((name, phase, fn))

                for name, phase, fn in selected:
                    log(f"=== Starting [phase {phase}] {name} ===")
                    store.update_ingestion_state(name, phase, "running")
                    try:
                        rev = fn(store, src_dir)
                        store.update_ingestion_state(name, phase, "done", revision=rev)
                    except Exception as exc:
                        if store.conn.in_transaction:
                            store.conn.rollback()
                        log(f"ERROR in {name}: {exc}")
                        store.update_ingestion_state(name, phase, "error", error=str(exc))

                if args.incremental:
                    added = store.backfill_advisory_packages()
                    if added:
                        log(f"Incremental backfill added {added:,} advisory_packages row(s).")

            if not args.skip_embed:
                run_embedding_pass(store, batch_size=args.batch_size)

            if args.prune_sources and src_dir.exists():
                log(f"Pruning cloned source repos at {src_dir}...")
                shutil.rmtree(src_dir, ignore_errors=True)

            if args.compact:
                log("Compacting SQLite storage (lossless compression + VACUUM)...")
                res = store.compact_storage(vacuum=True)
                log("Storage compaction complete: " + json.dumps(res))
            else:
                store.maintenance()
                if args.vacuum:
                    log("Compacting SQLite database (VACUUM)...")
                    store.vacuum()

            log("Final stats: " + json.dumps({
                k: v for k, v in store.stats().items() if k not in ("sources", "categories")
            }))
        finally:
            if not read_only:
                try:
                    store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except Exception:
                    pass
            store.close()


if __name__ == "__main__":
    main()
