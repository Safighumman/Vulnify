#!/usr/bin/env python3
"""Generate a small, clearly-synthetic offline dataset for Vulnify.

This is a DEVELOPMENT / DEMO fallback for when the real NVD, CISA KEV and FIRST
EPSS feeds cannot be downloaded (e.g. an offline judging room with no shared
drive, or CI). It writes files in the exact same shape as the real feeds so the
pipeline code path is identical:

    data/CVE-2025.json                      (FKIE/NVD 2.0 list of CVE objects)
    data/known_exploited_vulnerabilities.json   (CISA KEV catalogue shape)
    data/epss_scores-<today>.csv            (FIRST EPSS CSV: cve,epss,percentile)

The records are SYNTHETIC. Every generated CVE id is prefixed with the year and
a deterministic counter; descriptions say "(synthetic demo record)". Do NOT
present this data as real in a demo — run ``scripts/download_data.sh`` to fetch
the genuine feeds. The generator exists so the rest of the system can be
exercised, tested and screenshotted without network access.
"""
from __future__ import annotations

import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
DATA.mkdir(exist_ok=True)

RNG = random.Random(2026)  # deterministic output

# (vendor, product, [version bounds]) used for the sample asset list + dashboard.
PRODUCTS = [
    ("microsoft", "365_apps", "a"),
    ("microsoft", "windows_server_2022", "o"),
    ("microsoft", "windows_10", "o"),
    ("microsoft", "windows_11", "o"),
    ("microsoft", "edge", "a"),
    ("adobe", "acrobat_reader_dc", "a"),
    ("cisco", "ios_xe", "o"),
    ("cisco", "ios", "o"),
    ("vmware", "vsphere", "a"),
    ("vmware", "esxi", "a"),
    ("google", "chrome", "a"),
    ("openssl", "openssl", "a"),
    ("apache", "http_server", "a"),
    ("zoom", "zoom", "a"),
    ("wordpress", "wordpress", "a"),
    ("moodle", "moodle", "a"),
    ("mozilla", "firefox", "a"),
    ("fortinet", "fortios", "o"),
    ("paloaltonetworks", "pan-os", "o"),
    ("f5", "nginx", "a"),
    ("postgresql", "postgresql", "a"),
    ("oracle", "mysql", "a"),
    ("sap", "netweaver", "a"),
    ("siemens", "simatic", "a"),
    ("tp-link", "archer_router", "o"),
    ("dlink", "dir_router", "o"),
    ("magento", "magento", "a"),
    ("philips", "healthsuite", "a"),
    ("teamviewer", "teamviewer", "a"),
    ("ivanti", "connect_secure", "a"),
]

# Realistic-ish version anchors per product so version-range matching is testable.
VERSION_ANCHORS = {
    "openssl": [("3.0.0", "3.0.8"), ("1.1.1", "1.1.1w"), ("3.1.0", "3.1.4")],
    "http_server": [("2.4.0", "2.4.58"), ("2.4.49", "2.4.50")],
    "ios_xe": [("17.0", "17.9.4"), ("16.12", "16.12.10")],
    "vsphere": [("8.0", "8.0.2"), ("7.0", "7.0.3")],
    "chrome": [("120.0.0.0", "126.0.6478.55")],
    "wordpress": [("6.0", "6.4.3"), ("5.9", "6.0")],
    "moodle": [("4.1", "4.3.3"), ("4.0", "4.1")],
    "365_apps": [("*", "*")],
    "firefox": [("115.0", "126.0")],
}

CWES = [
    "CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-787", "CWE-125", "CWE-416",
    "CWE-20", "CWE-200", "CWE-287", "CWE-352", "CWE-434", "CWE-502", "CWE-22",
    "CWE-918", "CWE-269", "CWE-400", "CWE-306", "CWE-863", "CWE-611",
]

WEAKNESS_TEXT = {
    "CWE-79": "a cross-site scripting weakness",
    "CWE-89": "a SQL injection weakness",
    "CWE-78": "an OS command injection weakness",
    "CWE-94": "a code injection weakness",
    "CWE-787": "an out-of-bounds write (memory corruption) weakness",
    "CWE-125": "an out-of-bounds read weakness",
    "CWE-416": "a use-after-free weakness",
    "CWE-20": "an improper input validation weakness",
    "CWE-200": "an information disclosure weakness",
    "CWE-287": "an improper authentication weakness",
    "CWE-352": "a cross-site request forgery weakness",
    "CWE-434": "an unrestricted file upload weakness",
    "CWE-502": "an insecure deserialization weakness",
    "CWE-22": "a path traversal weakness",
    "CWE-918": "a server-side request forgery weakness",
    "CWE-269": "a privilege escalation weakness",
    "CWE-400": "an uncontrolled resource consumption weakness",
    "CWE-306": "a missing authentication weakness",
    "CWE-863": "an incorrect authorization weakness",
    "CWE-611": "an XML external entity (XXE) weakness",
}


def _bump(version: str, by: int = 1) -> str:
    parts = version.split(".")
    if not parts or not parts[-1].isdigit():
        return version + f".{by}"
    parts[-1] = str(int(parts[-1]) + by)
    return ".".join(parts)


def make_cve(seq: int) -> tuple[dict, float, bool, dict | None]:
    vendor, product, part = PRODUCTS[seq % len(PRODUCTS)]
    year = 2025
    cve_id = f"CVE-{year}-{10000 + seq}"

    cwe = RNG.choice(CWES)
    base = round(RNG.choice([3.1, 4.3, 5.5, 6.5, 7.2, 7.5, 8.1, 8.8, 9.1, 9.8]), 1)

    # Build a CPE match, with version bounds where we have anchors.
    anchors = VERSION_ANCHORS.get(product)
    cpe_match: dict = {
        "criteria": f"cpe:2.3:{part}:{vendor}:{product}:*:*:*:*:*:*:*:*",
        "vulnerable": True,
    }
    if anchors:
        start, end = RNG.choice(anchors)
        if start != "*":
            cpe_match["versionStartIncluding"] = start
        if end != "*":
            cpe_match["versionEndExcluding"] = end

    published = datetime(2025, 1, 1) + timedelta(
        days=RNG.randint(0, 360), hours=RNG.randint(0, 23)
    )

    record = {
        "id": cve_id,
        "sourceIdentifier": "demo@vulnify.local",
        "published": published.isoformat(),
        "lastModified": published.isoformat(),
        "vulnStatus": RNG.choice(["Analyzed", "Modified", "Awaiting Analysis"]),
        "descriptions": [
            {
                "lang": "en",
                "value": (
                    f"{vendor} {product.replace('_', ' ')} contains "
                    f"{WEAKNESS_TEXT.get(cwe, 'a security weakness')} that could be "
                    f"exploited by a remote attacker. (synthetic demo record)"
                ),
            }
        ],
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "demo@vulnify.local",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "baseScore": base,
                        "baseSeverity": (
                            "CRITICAL" if base >= 9 else "HIGH" if base >= 7
                            else "MEDIUM" if base >= 4 else "LOW"
                        ),
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    },
                }
            ]
        },
        "weaknesses": [
            {
                "source": "demo@vulnify.local",
                "type": "Primary",
                "description": [{"lang": "en", "value": cwe}],
            }
        ],
        "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [cpe_match]}]}],
        "references": [
            {"url": f"https://nvd.nist.gov/vuln/detail/{cve_id}", "tags": ["Vendor Advisory"]},
            {"url": f"https://example-vendor.test/security/{cve_id.lower()}", "tags": ["Patch"]},
        ],
    }

    epss = round(min(0.99, max(0.0001, RNG.betavariate(1.2, 6) + (0.3 if base >= 9 else 0))), 5)
    # ~12% of records are "known exploited"
    in_kev = RNG.random() < 0.12
    kev_entry = None
    if in_kev:
        kev_entry = {
            "cveID": cve_id,
            "vendorProject": vendor,
            "product": product.replace("_", " "),
            "vulnerabilityName": f"{vendor} {product} {WEAKNESS_TEXT.get(cwe, 'vulnerability')}",
            "dateAdded": (published + timedelta(days=RNG.randint(1, 30))).strftime("%Y-%m-%d"),
            "shortDescription": record["descriptions"][0]["value"],
            "requiredAction": "Apply mitigations per vendor instructions or discontinue use of the product.",
            "dueDate": (published + timedelta(days=RNG.randint(31, 60))).strftime("%Y-%m-%d"),
            "knownRansomwareCampaignUse": RNG.choice(["Known", "Unknown", "Unknown"]),
            "notes": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        }
    return record, epss, in_kev, kev_entry


def main(count: int = 600) -> None:
    cves: list[dict] = []
    epss_rows: list[tuple[str, float, float]] = []
    kev_entries: list[dict] = []

    sorted_epss = []
    for seq in range(count):
        record, epss, _in_kev, kev_entry = make_cve(seq)
        cves.append(record)
        sorted_epss.append((record["id"], epss))
        if kev_entry:
            kev_entries.append(kev_entry)

    # percentile = fraction of CVEs with EPSS <= this one
    ordered = sorted(sorted_epss, key=lambda x: x[1])
    rank = {cve: i for i, (cve, _) in enumerate(ordered)}
    n = max(1, len(ordered))
    for cve, epss in sorted_epss:
        epss_rows.append((cve, epss, round(rank[cve] / n, 4)))

    (DATA / "CVE-2025.json").write_text(json.dumps(cves, indent=1), encoding="utf-8")

    kev_doc = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities (SYNTHETIC DEMO)",
        "catalogVersion": "demo",
        "dateReleased": datetime.now().isoformat(),
        "count": len(kev_entries),
        "vulnerabilities": kev_entries,
    }
    (DATA / "known_exploited_vulnerabilities.json").write_text(
        json.dumps(kev_doc, indent=1), encoding="utf-8"
    )

    epss_name = f"epss_scores-{datetime.now():%Y-%m-%d}.csv"
    with open(DATA / epss_name, "w", newline="", encoding="utf-8") as f:
        f.write("#model_version:v2025.demo,score_date:synthetic\n")
        w = csv.writer(f)
        w.writerow(["cve", "epss", "percentile"])
        w.writerows(epss_rows)

    print(f"Wrote {len(cves)} synthetic CVEs, {len(kev_entries)} KEV entries, "
          f"{len(epss_rows)} EPSS rows to {DATA}")
    print("NOTE: synthetic demo data. Run scripts/download_data.sh for real feeds.")


if __name__ == "__main__":
    import sys

    main(int(sys.argv[1]) if len(sys.argv) > 1 else 600)
