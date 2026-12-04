#!/usr/bin/env python3
"""Offline Golden Evaluation Benchmark for secrag-mcp.

Measures intent classification accuracy, Hit@1, Hit@5, MRR@5, Top-5 unique-doc
diversity, GHSA/CVE lookup health, and warm query latency (p50/p95) against the
real read-only data/secrag/kb.sqlite without modifying any database state.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from secrag.retriever import HybridRetriever
from secrag.storage import KnowledgeStore

DEFAULT_GOLDEN = ROOT / "tests" / "eval_golden.json"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(math.ceil(len(ordered) * pct / 100.0)) - 1))
    return round(ordered[idx], 1)


def _hit_matches(hit: dict, spec: dict) -> bool:
    exp_sources = set(spec.get("expected_sources_any") or [])
    exp_cats = set(spec.get("expected_categories_any") or [])
    exp_subs = [s.lower() for s in (spec.get("expected_substrings_any") or [])]

    src_ok = (not exp_sources) or (hit.get("source") in exp_sources)
    cat_ok = (not exp_cats) or (hit.get("category") in exp_cats)
    if not (src_ok and cat_ok):
        return False
    if not exp_subs:
        return True
    hay = " ".join(
        [
            str(hit.get("title") or ""),
            str(hit.get("breadcrumb") or ""),
            str(hit.get("excerpt") or ""),
            " ".join(hit.get("cves") or []),
        ]
    ).lower()
    return any(sub in hay for sub in exp_subs)


def run_benchmark(data_dir: Path | None, golden_path: Path, verbose: bool = False) -> dict:
    spec_doc = json.loads(golden_path.read_text(encoding="utf-8"))
    store = KnowledgeStore(data_dir=data_dir, read_only=True)
    retr = HybridRetriever(store=store)
    try:
        # Warm up embeddings, reranker, and vector mmap before timing queries.
        _ = retr.search("OAuth redirect_uri validation", top_k=5)

        # 1. Advisory / CVE lookup checks
        lookup_results = []
        lookup_pass = 0
        for chk in spec_doc.get("lookup_checks") or []:
            t0 = time.perf_counter()
            res = store.lookup_cve(chk["advisory_id"])
            ms = round((time.perf_counter() - t0) * 1000, 1)
            matches = res.get("matches") or []
            sources = {m.get("source") for m in matches}
            linked = set(res.get("linked_cves") or [])
            ok = len(matches) >= int(chk.get("expect_min_matches", 1))
            if chk.get("expect_kev") is not None:
                ok = ok and (bool(res.get("is_kev")) == bool(chk["expect_kev"]))
            if chk.get("expect_sources_any"):
                ok = ok and bool(sources & set(chk["expect_sources_any"]))
            if chk.get("expect_linked_cves_any"):
                ok = ok and bool(linked & set(chk["expect_linked_cves_any"]))
            if ok:
                lookup_pass += 1
            lookup_results.append(
                {
                    "id": chk["id"],
                    "advisory_id": chk["advisory_id"],
                    "passed": ok,
                    "match_count": len(matches),
                    "is_kev": bool(res.get("is_kev")),
                    "linked_cves": sorted(linked),
                    "latency_ms": ms,
                }
            )

        # 1b. Deterministic SemVer package checks
        package_results = []
        package_pass = 0
        for pchk in spec_doc.get("package_checks") or []:
            t0 = time.perf_counter()
            res = store.check_package(
                pchk["package"],
                pchk["version"],
                ecosystem=pchk.get("ecosystem") or None,
            )
            ms = round((time.perf_counter() - t0) * 1000, 1)
            vuln_ids = {m["advisory_id"] for m in (res.get("vulnerable") or [])}
            ok = True
            if pchk.get("expect_vulnerable_ids_any"):
                ok = ok and bool(vuln_ids & set(pchk["expect_vulnerable_ids_any"]))
            if pchk.get("expect_not_vulnerable_ids"):
                ok = ok and not bool(vuln_ids & set(pchk["expect_not_vulnerable_ids"]))
            if pchk.get("expect_min_patched") is not None:
                ok = ok and int(res.get("patched_count") or 0) >= int(pchk["expect_min_patched"])
            if ok:
                package_pass += 1
            package_results.append(
                {
                    "id": pchk["id"],
                    "package": f"{pchk['package']}@{pchk['version']}",
                    "passed": ok,
                    "vulnerable_count": int(res.get("vulnerable_count") or 0),
                    "patched_count": int(res.get("patched_count") or 0),
                    "latency_ms": ms,
                }
            )

        # 2. Search queries
        queries = spec_doc.get("queries") or []
        intent_hits = 0
        hit1 = 0
        hit5 = 0
        mrr_sum = 0.0
        unique_docs_list: list[int] = []
        latencies: list[float] = []
        details = []

        for qspec in queries:
            q = qspec["query"]
            res = retr.search(q, top_k=5)
            hits = res.get("results") or []
            lat = float(res.get("latency_ms") or 0.0)
            latencies.append(lat)

            got_intent = res.get("intent")
            intent_ok = got_intent == qspec.get("expected_intent")
            if intent_ok:
                intent_hits += 1

            first_rank = 0
            for idx, h in enumerate(hits, start=1):
                if _hit_matches(h, qspec):
                    first_rank = idx
                    break
            if first_rank == 1:
                hit1 += 1
            if first_rank > 0:
                hit5 += 1
                mrr_sum += 1.0 / first_rank

            uniq_docs = len({h["doc_id"] for h in hits})
            unique_docs_list.append(uniq_docs)
            row = {
                "id": qspec["id"],
                "intent": got_intent,
                "expected_intent": qspec.get("expected_intent"),
                "intent_ok": intent_ok,
                "first_hit_rank": first_rank,
                "unique_docs": uniq_docs,
                "latency_ms": lat,
                "top3": [f"{h['source']}/{h['category']}:{h['title'][:55]}" for h in hits[:3]],
            }
            details.append(row)
            if verbose and (not intent_ok or first_rank == 0 or uniq_docs < qspec.get("min_unique_docs", 4)):
                print(
                    f"[MISS] {qspec['id']}: intent={got_intent} (want {qspec.get('expected_intent')}), "
                    f"rank={first_rank}, uniq={uniq_docs}, top3={row['top3']}"
                )

        n = max(1, len(queries))
        summary = {
            "total_queries": len(queries),
            "lookup_passed": lookup_pass,
            "lookup_total": len(lookup_results),
            "package_passed": package_pass,
            "package_total": len(package_results),
            "intent_accuracy": round(intent_hits / n, 4),
            "hit_at_1": round(hit1 / n, 4),
            "hit_at_5": round(hit5 / n, 4),
            "mrr_at_5": round(mrr_sum / n, 4),
            "avg_unique_docs_top5": round(sum(unique_docs_list) / n, 2),
            "latency_p50_ms": _percentile(latencies, 50),
            "latency_p95_ms": _percentile(latencies, 95),
            "lookups": lookup_results,
            "packages": package_results,
            "details": details,
        }
        return summary
    finally:
        store.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run secrag-mcp offline Golden Eval Benchmark")
    parser.add_argument("--data-dir", type=Path, default=None, help="Path to secrag data directory")
    parser.add_argument("--golden", type=Path, default=DEFAULT_GOLDEN, help="Path to eval_golden.json")
    parser.add_argument("--verbose", action="store_true", help="Print per-query misses")
    parser.add_argument("--json", action="store_true", help="Emit full JSON report")
    parser.add_argument("--check-thresholds", action="store_true", help="Exit nonzero if quality thresholds fail")
    args = parser.parse_args()

    report = run_benchmark(args.data_dir, args.golden, verbose=args.verbose)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(
            f"Golden Eval ({report['total_queries']} queries, {report['lookup_passed']}/{report['lookup_total']} lookups, "
            f"{report['package_passed']}/{report['package_total']} packages):\n"
            f"  intent_accuracy      = {report['intent_accuracy']:.2%}\n"
            f"  hit_at_1             = {report['hit_at_1']:.2%}\n"
            f"  hit_at_5             = {report['hit_at_5']:.2%}\n"
            f"  mrr_at_5             = {report['mrr_at_5']:.4f}\n"
            f"  avg_unique_docs_top5 = {report['avg_unique_docs_top5']:.2f}\n"
            f"  latency_p50_ms       = {report['latency_p50_ms']} ms\n"
            f"  latency_p95_ms       = {report['latency_p95_ms']} ms"
        )
        for lk in report["lookups"]:
            status = "PASS" if lk["passed"] else "FAIL"
            print(
                f"  lookup[{lk['id']}] {status}: matches={lk['match_count']}, "
                f"kev={lk['is_kev']}, linked={lk['linked_cves']} ({lk['latency_ms']} ms)"
            )
        for pk in report["packages"]:
            status = "PASS" if pk["passed"] else "FAIL"
            print(
                f"  package[{pk['id']}] {status}: {pk['package']} vuln={pk['vulnerable_count']}, "
                f"patched={pk['patched_count']} ({pk['latency_ms']} ms)"
            )

    if args.check_thresholds:
        failures = []
        if report["lookup_passed"] < report["lookup_total"]:
            failures.append(f"lookups {report['lookup_passed']}/{report['lookup_total']}")
        if report["package_passed"] < report["package_total"]:
            failures.append(f"packages {report['package_passed']}/{report['package_total']}")
        if report["intent_accuracy"] < 0.95:
            failures.append(f"intent_accuracy {report['intent_accuracy']:.2%} < 95%")
        if report["hit_at_5"] < 0.90:
            failures.append(f"hit_at_5 {report['hit_at_5']:.2%} < 90%")
        if report["avg_unique_docs_top5"] < 4.7:
            failures.append(f"avg_unique_docs_top5 {report['avg_unique_docs_top5']:.2f} < 4.70")
        if failures:
            print("THRESHOLD FAILURES: " + ", ".join(failures), file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
