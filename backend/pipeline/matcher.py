"""Match CVE records to normalized assets via CPE and version range."""
from __future__ import annotations

from typing import Any

from .loader import (
    _cve_body,
    extract_cpe_match_objects,
    extract_cvss,
    extract_cwes,
    extract_description,
    extract_references,
    load_cve_records,
)
from .normalizer import NormalizedAsset
from .version_utils import aggregate_verdict


def asset_cpe_matches(
    asset: NormalizedAsset, cpe_objects: list[dict]
) -> tuple[str | None, list[dict]]:
    """Return (precision, matching_cpe_objects) for an asset against a CVE.

    precision is 'exact' (vendor:product appears verbatim), 'wildcard' (vendor
    plus a fuzzy product hit), or None. The returned objects are only those that
    reference this asset's product, so version logic runs on the right rows.
    """
    vendor = asset.vendor.lower()
    product = asset.product.lower()
    exact_hits: list[dict] = []
    wildcard_hits: list[dict] = []

    for obj in cpe_objects:
        cpe_lower = obj["criteria"].lower()
        if f":{vendor}:{product}:" in cpe_lower:
            exact_hits.append(obj)
        elif (
            f":{vendor}:" in cpe_lower
            and product.replace("_", "") in cpe_lower.replace("_", "")
        ):
            wildcard_hits.append(obj)

    if exact_hits:
        return "exact", exact_hits
    if wildcard_hits:
        return "wildcard", wildcard_hits
    return None, []


def match_cves_to_assets(
    assets: list[NormalizedAsset],
    cve_items: list[dict] | None = None,
    year: int | None = None,
) -> list[dict[str, Any]]:
    if cve_items is None:
        cve_items = load_cve_records(year=year)

    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    for item in cve_items:
        cve = _cve_body(item)
        cve_id = cve.get("id") or cve.get("CVE_data_meta", {}).get("ID", "")
        if not cve_id:
            continue
        cve_id = cve_id.upper()

        cpe_objects = extract_cpe_match_objects(item)
        if not cpe_objects:
            continue

        precomputed = None

        for asset in assets:
            precision, hits = asset_cpe_matches(asset, cpe_objects)
            if precision is None:
                continue
            key = (cve_id, asset.vendor, asset.product)
            if key in seen:
                continue
            seen.add(key)

            version_status, affected_range = aggregate_verdict(asset.version, hits)

            if precomputed is None:
                precomputed = {
                    "cvss": extract_cvss(item),
                    "description": extract_description(item),
                    "cwes": extract_cwes(item),
                    "references": extract_references(item),
                }

            results.append(
                {
                    "cve_id": cve_id,
                    "affected_asset": asset.display_name,
                    "original_asset": asset.original_name,
                    "asset_version": asset.version,
                    "vendor": asset.vendor,
                    "product": asset.product,
                    "cvss": precomputed["cvss"],
                    "description": precomputed["description"],
                    "cwes": precomputed["cwes"],
                    "references": precomputed["references"],
                    "cpe_matches": [h["criteria"] for h in hits[:3]],
                    "matched_cpe": hits[0]["criteria"] if hits else None,
                    "cpe_precision": precision,
                    "version_status": version_status,
                    "affected_range": affected_range,
                    "normalization_method": asset.match_method,
                    "normalization_score": asset.match_score,
                }
            )

    return results
