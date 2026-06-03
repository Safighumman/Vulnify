"""End-to-end pipeline tests using in-memory synthetic feeds (no files needed)."""
from pipeline.brief import build_brief
from pipeline.matcher import match_cves_to_assets
from pipeline.normalizer import normalize_asset, normalize_assets
from pipeline.ranker import enrich_and_rank


def _analyze(asset_text, sample_cves, kev_set, epss_map):
    normalized, failed = normalize_assets(asset_text)
    matches = match_cves_to_assets(normalized, cve_items=sample_cves)
    ranked = enrich_and_rank(matches, kev_set, epss_map)
    return normalized, failed, ranked


def test_normalizer_exact_and_fuzzy():
    a = normalize_asset("OpenSSL", "3.0.7")
    assert a is not None and a.vendor == "openssl" and a.match_method == "exact"
    # informal name should fuzzy-match to the M365 entry
    b = normalize_asset("Office 365", "Current")
    assert b is not None and b.vendor == "microsoft"


def test_unmatched_asset_is_reported():
    normalized, failed = normalize_assets("Totally Made Up Product 9000")
    assert not normalized
    assert failed and failed[0]["name"].startswith("Totally Made Up")


def test_matching_filters_to_relevant_products(sample_cves, kev_set, epss_map):
    _, _, ranked = _analyze("OpenSSL | 3.0.7", sample_cves, kev_set, epss_map)
    ids = {r["cve_id"] for r in ranked}
    # OpenSSL CVEs match; Cisco/Apache do not
    assert "CVE-2025-0001" in ids
    assert "CVE-2025-0004" not in ids


def test_version_in_range_vs_out(sample_cves, kev_set, epss_map):
    _, _, ranked = _analyze("OpenSSL | 3.0.7", sample_cves, kev_set, epss_map)
    by_id = {r["cve_id"]: r for r in ranked}
    assert by_id["CVE-2025-0001"]["version_status"] == "in_range"
    assert by_id["CVE-2025-0002"]["version_status"] == "out_of_range"
    # out-of-range is surfaced as a likely false positive
    assert by_id["CVE-2025-0002"]["status"] == "false_positive"
    # in-range earns a higher trust score than out-of-range
    assert by_id["CVE-2025-0001"]["trust_score"] > by_id["CVE-2025-0002"]["trust_score"]


def test_kev_is_ranked_first(sample_cves, kev_set, epss_map):
    # Apache CVE is in KEV; it should sort above non-KEV findings.
    _, _, ranked = _analyze(
        "OpenSSL | 3.0.7\nApache HTTP Server | 2.4.57", sample_cves, kev_set, epss_map
    )
    assert ranked[0]["cve_id"] == "CVE-2025-0003"
    assert ranked[0]["kev"] is True
    assert ranked[0]["rank"] == 1


def test_required_output_columns_present(sample_cves, kev_set, epss_map):
    _, _, ranked = _analyze("Apache HTTP Server | 2.4.57", sample_cves, kev_set, epss_map)
    row = ranked[0]
    for col in ["cve_id", "affected_asset", "cvss", "epss", "kev_flag", "risk_summary"]:
        assert col in row
    assert row["kev_flag"] in ("yes", "no")
    assert isinstance(row["risk_summary"], str) and row["risk_summary"]


def test_brief_generation(sample_cves, kev_set, epss_map):
    normalized, failed, ranked = _analyze(
        "Apache HTTP Server | 2.4.57\nMade Up Thing", sample_cves, kev_set, epss_map
    )
    result = {
        "success": True,
        "results": ranked,
        "assets_normalized": [
            {"original": a.original_name, "cpe": a.cpe, "match_method": a.match_method,
             "match_score": a.match_score}
            for a in normalized
        ],
        "failed_assets": failed,
        "summary": {
            "total_assets": 2, "normalized_count": 1, "failed_count": 1,
            "matched_cves": len(ranked), "kev_count": 1, "critical_cvss_count": 0,
        },
    }
    md = build_brief(result)
    assert "# Vulnify Priority Brief" in md
    assert "Patch today" in md
    assert "Made Up Thing" in md  # blind spot surfaced
    assert "CVE-2025-0003" in md
