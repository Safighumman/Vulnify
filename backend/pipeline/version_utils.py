"""Version-range matching for CVE applicability (stretch goal).

The core matcher decides *whether a product is affected*. This module decides
*whether the user's specific version is affected*, using the version constraints
that NVD attaches to each CPE match:

    versionStartIncluding / versionStartExcluding
    versionEndIncluding   / versionEndExcluding

and the explicit version field inside the CPE 2.3 string. This turns a coarse
"OpenSSL is affected" into a precise "OpenSSL 3.0.7 is within the affected
range 3.0.0 - 3.0.8", which is exactly what removes false positives.

Version strings in the wild are messy ("3.0.7", "2.4.57", "17.9", "22H2",
"Current", "1.1.1w", "2024.001"). We parse a best-effort numeric tuple and are
deliberately conservative: when a version cannot be compared we never *hide* a
finding, we only mark it as unconfirmed.
"""
from __future__ import annotations

import re

# Verdict precedence: lower number wins when a product has several CPE matches.
# A single in-range match should beat any number of out-of-range ones, so we
# never suppress a genuine finding because of an unrelated version row.
_PRECEDENCE = {
    "in_range": 0,
    "all_versions": 1,
    "version_unknown": 2,
    "out_of_range": 3,
}

_NON_COMPARABLE = {"", "current", "latest", "n/a", "na", "unknown", "any", "-", "*"}


def parse_version(value: str | None) -> tuple[int, ...] | None:
    """Extract a comparable numeric tuple from a messy version string.

    Returns None when the string carries no usable numbers (e.g. "Current"),
    which the caller treats as "cannot compare", never as "not affected".
    """
    if value is None:
        return None
    s = str(value).strip().lower()
    if s in _NON_COMPARABLE:
        return None
    nums = re.findall(r"\d+", s)
    if not nums:
        return None
    return tuple(int(n) for n in nums[:6])  # cap depth to keep comparisons sane


def compare_versions(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    """Compare two parsed version tuples, zero-padding the shorter one."""
    length = max(len(a), len(b))
    a = a + (0,) * (length - len(a))
    b = b + (0,) * (length - len(b))
    return (a > b) - (a < b)


def _cpe_version_field(criteria: str | None) -> str | None:
    if not criteria:
        return None
    parts = criteria.split(":")
    return parts[5] if len(parts) > 5 else None


def match_version_verdict(user_version: str | None, cpe_match: dict) -> str:
    """Decide how a single CPE match applies to the user's version.

    Returns one of: in_range, out_of_range, all_versions, version_unknown.
    """
    criteria = cpe_match.get("criteria") or cpe_match.get("cpe23Uri")
    cpe_ver = _cpe_version_field(criteria)
    has_explicit = cpe_ver not in (None, "*", "-", "")

    vsi = cpe_match.get("versionStartIncluding")
    vse = cpe_match.get("versionStartExcluding")
    vei = cpe_match.get("versionEndIncluding")
    vee = cpe_match.get("versionEndExcluding")
    has_bounds = any([vsi, vse, vei, vee])

    uv = parse_version(user_version)

    if uv is None:
        # We cannot place the user's version. A pure wildcard with no bounds
        # still applies to every version, so report it as such.
        if not has_explicit and not has_bounds:
            return "all_versions"
        return "version_unknown"

    if has_explicit:
        cv = parse_version(cpe_ver)
        if cv is None:
            return "version_unknown"
        return "in_range" if compare_versions(uv, cv) == 0 else "out_of_range"

    if has_bounds:
        ok = True
        if vsi and (p := parse_version(vsi)) and compare_versions(uv, p) < 0:
            ok = False
        if vse and (p := parse_version(vse)) and compare_versions(uv, p) <= 0:
            ok = False
        if vei and (p := parse_version(vei)) and compare_versions(uv, p) > 0:
            ok = False
        if vee and (p := parse_version(vee)) and compare_versions(uv, p) >= 0:
            ok = False
        return "in_range" if ok else "out_of_range"

    return "all_versions"


def describe_range(cpe_match: dict) -> str | None:
    """Human-readable affected-range label, e.g. '>= 3.0.0, < 3.0.8'."""
    vsi = cpe_match.get("versionStartIncluding")
    vse = cpe_match.get("versionStartExcluding")
    vei = cpe_match.get("versionEndIncluding")
    vee = cpe_match.get("versionEndExcluding")
    parts: list[str] = []
    if vsi:
        parts.append(f">= {vsi}")
    if vse:
        parts.append(f"> {vse}")
    if vei:
        parts.append(f"<= {vei}")
    if vee:
        parts.append(f"< {vee}")
    if parts:
        return ", ".join(parts)
    cpe_ver = _cpe_version_field(cpe_match.get("criteria") or cpe_match.get("cpe23Uri"))
    if cpe_ver and cpe_ver not in ("*", "-", ""):
        return f"= {cpe_ver}"
    return None


def aggregate_verdict(
    user_version: str | None, cpe_matches: list[dict]
) -> tuple[str, str | None]:
    """Combine per-match verdicts for one product into a single verdict.

    Returns (verdict, affected_range_label). The label comes from the match
    that produced the winning verdict so the UI can explain *why*.
    """
    best: str | None = None
    best_rank = 99
    best_label: str | None = None
    for m in cpe_matches:
        verdict = match_version_verdict(user_version, m)
        rank = _PRECEDENCE[verdict]
        if best is None or rank < best_rank:
            best, best_rank, best_label = verdict, rank, describe_range(m)
    return best or "version_unknown", best_label


VERSION_STATUS_LABEL = {
    "in_range": "Version in affected range",
    "out_of_range": "Your version may be outside the affected range",
    "all_versions": "All versions affected",
    "version_unknown": "Version not specified",
}
