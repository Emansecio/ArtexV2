"""Zero-dependency version normalization, comparison, and advisory range evaluation."""

from __future__ import annotations

import re
from typing import Optional

ECOSYSTEM_ALIASES: dict[str, str] = {
    "npm": "npm",
    "node": "npm",
    "nodejs": "npm",
    "javascript": "npm",
    "js": "npm",
    "typescript": "npm",
    "pypi": "pypi",
    "pip": "pypi",
    "python": "pypi",
    "go": "go",
    "golang": "go",
    "maven": "maven",
    "java": "maven",
    "gradle": "maven",
    "packagist": "packagist",
    "composer": "packagist",
    "php": "packagist",
    "drupal": "packagist",
    "rubygems": "rubygems",
    "gem": "rubygems",
    "ruby": "rubygems",
    "nuget": "nuget",
    "dotnet": "nuget",
    "csharp": "nuget",
    "crates.io": "crates.io",
    "cargo": "crates.io",
    "rust": "crates.io",
    "hex": "hex",
    "elixir": "hex",
    "pub": "pub",
    "dart": "pub",
    "flutter": "pub",
    "swift": "swift",
    "swifturl": "swift",
    "cocoapods": "cocoapods",
    "wordpress": "wordpress",
    "wp": "wordpress",
    "cpan": "cpan",
    "perl": "cpan",
}

_EPOCH_RE = re.compile(r"^(?P<epoch>\d+):(?P<rest>.+)$")
_VERSION_CORE_RE = re.compile(
    r"^[vV]?(?P<nums>\d+(?:\.\d+)*)(?P<tail>.*)$"
)
_PRE_TOKEN_RE = re.compile(r"([a-zA-Z]+|\d+)")
_GHSA_ID_RE = re.compile(r"\bGHSA-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}\b", re.IGNORECASE)
_CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_AFFECTED_LINE_RE = re.compile(r"^\s*-\s*`([^`]+)`(?:\s*\(([^)]*)\))?")
_SEVERITY_LINE_RE = re.compile(r"^Severity:\s*([a-zA-Z]+)", re.IGNORECASE | re.MULTILINE)

_FINAL_QUALIFIERS = {"final", "release", "ga"}
_POST_QUALIFIERS = {"post", "patch", "hotfix", "p", "sp"}
_PRE_ORDER = {
    "dev": 0,
    "snapshot": 1,
    "alpha": 2,
    "a": 2,
    "beta": 3,
    "b": 3,
    "preview": 4,
    "pre": 4,
    "m": 4,
    "milestone": 4,
    "rc": 5,
    "cr": 5,
}


def normalize_ecosystem(ecosystem: str) -> str:
    raw = (ecosystem or "").strip().lower()
    if not raw:
        return ""
    if raw in ECOSYSTEM_ALIASES:
        return ECOSYSTEM_ALIASES[raw]
    # Infer ecosystem from CVE5 collectionURL hints when present.
    if "npmjs" in raw or "registry.npmjs" in raw:
        return "npm"
    if "pypi.org" in raw or "pypi.python.org" in raw:
        return "pypi"
    if "pkg.go.dev" in raw or "proxy.golang" in raw:
        return "go"
    if "maven" in raw:
        return "maven"
    if "packagist" in raw:
        return "packagist"
    if "rubygems" in raw:
        return "rubygems"
    if "nuget" in raw:
        return "nuget"
    if "crates.io" in raw:
        return "crates.io"
    if "hex.pm" in raw:
        return "hex"
    if "wordpress.org" in raw:
        return "wordpress"
    if "cpan.org" in raw:
        return "cpan"
    return raw


def ecosystem_query_values(eco_norm: str) -> tuple[str, ...]:
    """Return equivalent ecosystem strings stored in advisory_packages for query filtering."""
    if not eco_norm:
        return ()
    aliases = {
        "wordpress": ("wordpress", "https://wordpress.org/plugins", "https://wordpress.org/themes"),
        "pypi": ("pypi", "https://pypi.python.org"),
        "hex": ("hex", "https://repo.hex.pm"),
        "cpan": ("cpan", "https://cpan.org/modules"),
    }
    return aliases.get(eco_norm, (eco_norm,))


def normalize_package(name: str) -> str:
    return (name or "").strip().lower()


def extract_package_artifact(package_norm: str) -> str:
    """Return the trailing segment after the last ':' or '/', or '' for unscoped names."""
    if not package_norm:
        return ""
    idx = max(package_norm.rfind(":"), package_norm.rfind("/"))
    if idx < 0 or idx + 1 >= len(package_norm):
        return ""
    return package_norm[idx + 1 :]


def parse_version(raw: str) -> Optional[tuple[int, tuple[int, ...], int, tuple[tuple[int, int | str], ...]]]:
    """Parse a version string into a sortable key: (epoch, numeric_parts, stage_rank, tail_parts).

    stage_rank: -1 for pre-release (dev/alpha/beta/rc), 0 for final release, +1 for post/patch.
    Returns None when the string has no leading numeric version (e.g. 'unspecified', 'n/a', '*').
    """
    s = (raw or "").strip()
    if not s:
        return None
    if re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", s):
        return None
    # Strip build metadata (+...) which does not affect SemVer precedence.
    if "+" in s:
        s = s.split("+", 1)[0].strip()
    epoch = 0
    m_ep = _EPOCH_RE.match(s)
    if m_ep:
        epoch = int(m_ep.group("epoch"))
        s = m_ep.group("rest").strip()
    m = _VERSION_CORE_RE.match(s)
    if not m:
        return None

    nums_list = [int(p) for p in m.group("nums").split(".")]
    while len(nums_list) > 1 and nums_list[-1] == 0:
        nums_list.pop()
    nums = tuple(nums_list)

    tail = m.group("tail").strip()
    if not tail:
        return (epoch, nums, 0, ())

    # Reject non-version trailing junk like "1.2.3 and earlier" or "1.0, 2.0".
    if " " in tail or "," in tail or "<" in tail or ">" in tail:
        return None

    # OpenSSL-style single-letter patch suffix directly attached to digits (e.g. 1.1.1k).
    if len(tail) == 1 and tail.isalpha():
        return (epoch, nums, 1, ((2, tail.lower()),))

    tokens = _PRE_TOKEN_RE.findall(tail.lstrip("-._"))
    if not tokens:
        return (epoch, nums, 0, ())

    first = tokens[0].lower()
    if first in _FINAL_QUALIFIERS and len(tokens) == 1:
        return (epoch, nums, 0, ())

    stage_rank = -1
    if (
        first in _POST_QUALIFIERS
        or (first in _FINAL_QUALIFIERS and len(tokens) > 1)
        or (first == "r" and len(tokens) >= 2 and tokens[1].isdigit())
    ):
        stage_rank = 1

    norm_tail: list[tuple[int, int | str]] = []
    for tok in tokens:
        if tok.isdigit():
            norm_tail.append((0, int(tok)))
        else:
            low = tok.lower()
            if low in _PRE_ORDER:
                norm_tail.append((1, _PRE_ORDER[low]))
            else:
                norm_tail.append((2, low))
    return (epoch, nums, stage_rank, tuple(norm_tail))


def compare_versions(a: str, b: str) -> Optional[int]:
    """Compare two version strings: returns -1 (a < b), 0 (a == b), 1 (a > b), or None."""
    pa = parse_version(a)
    pb = parse_version(b)
    if pa is None or pb is None:
        return None
    if pa < pb:
        return -1
    if pa > pb:
        return 1
    return 0


def _strip_quotes(raw: str) -> str:
    s = (raw or "").strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1].strip()
    return s


def version_in_range(
    version: str,
    introduced: str = "",
    fixed: str = "",
    last_affected: str = "",
) -> Optional[bool]:
    """Evaluate whether `version` falls in [introduced, fixed) or [introduced, last_affected].

    - introduced == "" or "0" represents an unbounded lower bound.
    - Returns True if vulnerable, False if not vulnerable, None if evaluation is indeterminate.
    """
    if parse_version(version) is None:
        return None

    intro = _strip_quotes(introduced)
    fix = _strip_quotes(fixed)
    last = _strip_quotes(last_affected)

    if not fix and not last and intro and (
        "," in intro or intro.startswith("<") or intro.startswith(">=") or intro.startswith("=") or intro.startswith("fixed:")
    ):
        intervals = _split_ver_tokens_to_intervals(intro)
        if not intervals:
            return None
        any_false = False
        any_none = False
        for i_intro, i_fix, i_last in intervals:
            if i_intro == intro and not i_fix and not i_last:
                return None
            v = version_in_range(version, i_intro, i_fix, i_last)
            if v is True:
                return True
            if v is False:
                any_false = True
            else:
                any_none = True
        if any_false and not any_none:
            return False
        return None

    if intro and intro not in ("0", "0.0", "0.0.0", "*"):
        strict_gt = intro.startswith(">") and not intro.startswith(">=")
        if strict_gt:
            intro_ver = intro[1:].strip()
        elif intro.startswith(">="):
            intro_ver = intro[2:].strip()
        else:
            intro_ver = intro
        cmp_intro = compare_versions(version, intro_ver)
        if cmp_intro is None:
            return None
        if strict_gt:
            if cmp_intro <= 0:
                return False
        elif cmp_intro < 0:
            return False

    if fix:
        cmp_fix = compare_versions(version, fix)
        if cmp_fix is None:
            return None
        return cmp_fix < 0

    if last:
        cmp_last = compare_versions(version, last)
        if cmp_last is None:
            return None
        return cmp_last <= 0

    if intro:
        return True

    return None


def _split_ver_tokens_to_intervals(ver_csv: str) -> list[tuple[str, str, str]]:
    """Split GHSA markdown range tokens like '>=0, fixed:2.5.4, >=3.0.0, <3.1.3'
    into clean (introduced, fixed, last_affected) intervals.
    """
    intervals: list[tuple[str, str, str]] = []
    cur_intro = ""
    has_open = False
    for raw_part in ver_csv.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if part.startswith(">="):
            if has_open and cur_intro:
                intervals.append((cur_intro, "", ""))
            cur_intro = part[2:].strip()
            has_open = True
        elif part.startswith(">"):
            if has_open and cur_intro:
                intervals.append((cur_intro, "", ""))
            cur_intro = ">" + part[1:].strip()
            has_open = True
        elif part.startswith("fixed:"):
            intervals.append((cur_intro or "0", part[6:].strip(), ""))
            cur_intro = ""
            has_open = False
        elif part.startswith("<="):
            intervals.append((cur_intro or "0", "", part[2:].strip()))
            cur_intro = ""
            has_open = False
        elif part.startswith("<"):
            intervals.append((cur_intro or "0", part[1:].strip(), ""))
            cur_intro = ""
            has_open = False
        elif part.startswith("=="):
            exact = part[2:].strip()
            if exact:
                intervals.append((exact, "", exact))
            cur_intro = ""
            has_open = False
        elif part.startswith("="):
            exact = part[1:].strip()
            if exact:
                intervals.append((exact, "", exact))
            cur_intro = ""
            has_open = False
        else:
            # Unknown operator/token: do not emit an unbounded open interval.
            cur_intro = ""
            has_open = False
    if has_open and cur_intro:
        intervals.append((cur_intro, "", ""))
    return intervals


def parse_ghsa_affected_markdown(
    full_text: str,
    title: str,
    cves: str = "",
) -> list[tuple[str, str, str, str, str, str, str, str, str]]:
    """Parse existing GHSA documents' `### Affected Packages` section into advisory_packages tuples.

    Returns list of:
      (advisory_id, cve_id, ecosystem, package_name, introduced, fixed, last_affected, severity, summary)
    """
    m_ghsa = _GHSA_ID_RE.search(title or "") or _GHSA_ID_RE.search((full_text or "")[:300])
    if not m_ghsa:
        return []
    advisory_id = m_ghsa.group(0).upper()

    cve_list = _CVE_ID_RE.findall(cves or "") or _CVE_ID_RE.findall(title or "")
    primary_cve = cve_list[0].upper() if cve_list else ""

    m_sev = _SEVERITY_LINE_RE.search((full_text or "")[:500])
    severity = m_sev.group(1).lower() if m_sev else ""
    if severity == "moderate":
        severity = "medium"

    summary = (title or "").strip()
    if ": " in summary:
        summary = summary.split(": ", 1)[1].strip()
    summary = summary[:240]

    marker = "### Affected Packages"
    idx = (full_text or "").find(marker)
    if idx < 0:
        return []

    block = full_text[idx + len(marker) :]
    next_hdr = block.find("\n### ")
    if next_hdr >= 0:
        block = block[:next_hdr]

    rows: list[tuple[str, str, str, str, str, str, str, str, str]] = []
    for line in block.splitlines():
        m = _AFFECTED_LINE_RE.match(line)
        if not m:
            continue
        eco_pkg = m.group(1).strip()
        ver_csv = (m.group(2) or "").strip()
        if ":" in eco_pkg:
            eco_raw, pkg_name = eco_pkg.split(":", 1)
        else:
            eco_raw, pkg_name = "", eco_pkg
        eco = normalize_ecosystem(eco_raw)
        pkg_name = pkg_name.strip()
        if not pkg_name:
            continue
        intervals = _split_ver_tokens_to_intervals(ver_csv) if ver_csv else []
        if not intervals:
            rows.append((advisory_id, primary_cve, eco, pkg_name, "", "", "", severity, summary))
            continue
        for intro, fix, last_aff in intervals:
            rows.append((advisory_id, primary_cve, eco, pkg_name, intro, fix, last_aff, severity, summary))
    return rows
