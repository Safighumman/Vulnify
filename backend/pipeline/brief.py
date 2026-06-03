"""Generate a one-page, management-ready security brief from an analysis result.

This is the "one-page summary brief" stretch goal. The brief is the artefact the
sysadmin in Use Case 1 attaches to a weekly report: what to patch today, what to
schedule, and an honest note about coverage and limitations. Output is Markdown
so it renders anywhere and prints cleanly.
"""
from __future__ import annotations

from datetime import date
from typing import Any


def _fmt_pct(x: float | None) -> str:
    return f"{(x or 0) * 100:.1f}%"


def _action_line(r: dict[str, Any]) -> str:
    asset = r.get("affected_asset", "asset")
    cve = r.get("cve_id", "")
    sev = r.get("severity", "")
    flags = []
    if r.get("kev"):
        flags.append("**actively exploited**")
    if r.get("ransomware") == "Known":
        flags.append("ransomware")
    if r.get("version_status") == "in_range":
        flags.append("version in range")
    flag_str = f" ({', '.join(flags)})" if flags else ""
    mitigation = (r.get("mitigation") or "").split(".")[0].strip()
    return (
        f"- **{cve}** - {asset} - {sev}, EPSS {_fmt_pct(r.get('epss'))}{flag_str}. "
        f"{mitigation}."
    )


def build_brief(result: dict[str, Any], title: str = "Vulnify Priority Brief") -> str:
    """Return a Markdown one-page brief for an analysis result dict."""
    if not result.get("success"):
        return f"# {title}\n\n_No analysis available: {result.get('error', 'unknown error')}_\n"

    s = result.get("summary", {})
    rows: list[dict] = result.get("results", [])
    normalized = result.get("assets_normalized", [])
    failed = result.get("failed_assets", [])

    # "Patch today" = KEV first, then critical, capped to a readable handful.
    patch_today = [r for r in rows if r.get("kev")][:8]
    if len(patch_today) < 5:
        extra = [
            r for r in rows
            if not r.get("kev")
            and r.get("severity") == "Critical"
            and r.get("status") != "false_positive"
        ]
        patch_today += extra[: 5 - len(patch_today)]

    schedule = [
        r for r in rows
        if r not in patch_today
        and r.get("status") == "confirmed"
        and (r.get("severity") in ("Critical", "High"))
    ][:10]

    lines: list[str] = []
    lines.append(f"# {title}")
    lines.append(f"_Generated {date.today().isoformat()} from offline NVD, CISA KEV and FIRST EPSS feeds._")
    lines.append("")
    lines.append("## Executive summary")
    lines.append("")
    lines.append(
        f"We analysed **{s.get('total_assets', 0)} assets** "
        f"({s.get('normalized_count', len(normalized))} recognised, "
        f"{s.get('failed_count', len(failed))} unmatched) against the current CVE feed. "
        f"This surfaced **{s.get('matched_cves', 0)} relevant findings**, of which "
        f"**{s.get('kev_count', 0)} are confirmed actively exploited (CISA KEV)** and "
        f"**{s.get('critical_cvss_count', 0)} are Critical (CVSS 9.0+)**."
    )
    lines.append("")
    if patch_today:
        lines.append(f"**Recommended action: patch the {len(patch_today)} items below first.**")
    else:
        lines.append("**No actively-exploited or critical items in scope right now.** Maintain routine patching.")
    lines.append("")

    lines.append("## Patch today (highest urgency)")
    lines.append("")
    if patch_today:
        lines.extend(_action_line(r) for r in patch_today)
    else:
        lines.append("- None.")
    lines.append("")

    if schedule:
        lines.append("## Schedule this cycle (confirmed, high impact)")
        lines.append("")
        lines.extend(_action_line(r) for r in schedule)
        lines.append("")

    lines.append("## Coverage and blind spots")
    lines.append("")
    if normalized:
        lines.append("Recognised assets:")
        for a in normalized:
            method = a.get("match_method", "?")
            score = a.get("match_score")
            score_str = f", {score:.0f}% match" if isinstance(score, (int, float)) else ""
            lines.append(f"- {a.get('original', '?')} -> `{a.get('cpe', '?')}` ({method}{score_str})")
        lines.append("")
    if failed:
        lines.append(
            "**Unmatched assets (potential blind spots - no CVEs could be checked for these):**"
        )
        for f in failed:
            lines.append(f"- {f.get('name', '?')} - {f.get('reason', 'no CPE match')}")
        lines.append("")

    lines.append("## How to read this")
    lines.append("")
    lines.append("- **KEV** = on CISA's Known Exploited Vulnerabilities list: treat as patch-now.")
    lines.append("- **EPSS** = FIRST's probability of exploitation in the next 30 days.")
    lines.append("- **CVSS** = severity if exploited (0-10).")
    lines.append("- **Trust score** = our confidence the finding genuinely applies to your asset.")
    lines.append("")
    lines.append("## Honest limitations")
    lines.append("")
    lines.append(
        "- A wrong product-to-CPE mapping causes a **silent miss** - the CVE simply will not appear. "
        "Check the unmatched list above."
    )
    lines.append("- A low EPSS score is not a guarantee of safety; it means exploitation is not yet widespread.")
    lines.append("- Absence from KEV does not prove a CVE is unexploited, only that exploitation is not CISA-confirmed.")
    lines.append("- Version matching is best-effort; verify the exact build before deprioritising an out-of-range item.")
    lines.append("")
    lines.append("_Vulnify - turning the CVE firehose into a short, prioritised action list._")
    return "\n".join(lines)
