#!/usr/bin/env python3
"""CLI entry point for Vulnify.

Examples:
    python run_analysis.py data/sample_asset_list.txt
    python run_analysis.py assets.txt --top 50 --csv report.csv
    python run_analysis.py assets.txt --brief brief.md
    python run_analysis.py assets.txt --json out.json --hide-fp
"""
import argparse
import csv as csv_mod
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "backend"))

from tabulate import tabulate

from pipeline.brief import build_brief
from pipeline.service import run_analysis

CSV_COLUMNS = [
    "rank", "cve_id", "affected_asset", "asset_version", "status", "severity",
    "cvss", "trust_score", "epss", "epss_percentile", "kev_flag",
    "version_status", "affected_range", "weakness", "risk_summary", "mitigation",
    "cve_url",
]


def write_csv(rows: list[dict], path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv_mod.DictWriter(f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Vulnify - CVE-to-My-Stack Translator")
    parser.add_argument(
        "asset_file",
        nargs="?",
        default="data/sample_asset_list.txt",
        help="Path to asset list (default: data/sample_asset_list.txt)",
    )
    parser.add_argument("--top", type=int, default=25, help="Rows to print (default 25)")
    parser.add_argument("--year", type=int, help="Restrict to a single CVE year file")
    parser.add_argument("--csv", metavar="PATH", help="Write full results to a CSV file")
    parser.add_argument("--brief", metavar="PATH", help="Write a one-page Markdown brief")
    parser.add_argument("--json", metavar="PATH", help="Write the full result as JSON")
    parser.add_argument(
        "--hide-fp", action="store_true", help="Hide likely false positives from the table"
    )
    args = parser.parse_args()

    path = Path(args.asset_file)
    if not path.exists():
        print(f"File not found: {path}", file=sys.stderr)
        sys.exit(1)

    text = path.read_text(encoding="utf-8")
    result = run_analysis(text, year=args.year)

    if not result.get("success"):
        print("Error:", result.get("error"), file=sys.stderr)
        if result.get("failed_assets"):
            print("Unmatched:", ", ".join(a["name"] for a in result["failed_assets"]))
        sys.exit(1)

    rows = result.get("results", [])
    s = result["summary"]

    if args.csv:
        write_csv(rows, Path(args.csv))
        print(f"Wrote {len(rows)} rows to {args.csv}")
    if args.brief:
        Path(args.brief).write_text(build_brief(result), encoding="utf-8")
        print(f"Wrote one-page brief to {args.brief}")
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"Wrote JSON to {args.json}")

    print(
        f"\n{s['matched_cves']} findings | "
        f"KEV {s['kev_count']} | Critical {s['critical_cvss_count']} | "
        f"confirmed {s['confirmed_count']} / review {s['review_count']} / "
        f"likely-FP {s['false_positive_count']} | "
        f"version in-range {s['version_in_range_count']} / out-of-range {s['version_out_of_range_count']}\n"
    )
    if result.get("failed_assets"):
        print("Unmatched assets (blind spots):",
              ", ".join(a["name"] for a in result["failed_assets"]), "\n")

    table_rows = [r for r in rows if not (args.hide_fp and r["status"] == "false_positive")]
    table = [
        [
            r["rank"],
            r["cve_id"],
            r["affected_asset"][:28],
            r.get("cvss") or "-",
            f"{r['epss']:.3f}",
            r["kev_flag"],
            {"in_range": "in-range", "out_of_range": "OUT", "all_versions": "all", "version_unknown": "?"}.get(
                r.get("version_status"), "?"
            ),
            r["trust_score"],
        ]
        for r in table_rows[: args.top]
    ]
    print(
        tabulate(
            table,
            headers=["#", "CVE", "Asset", "CVSS", "EPSS", "KEV", "Ver", "Trust"],
            tablefmt="simple",
        )
    )
    if len(table_rows) > args.top:
        print(f"\n... and {len(table_rows) - args.top} more (use --csv for the full report)")


if __name__ == "__main__":
    main()
