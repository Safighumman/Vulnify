"""Tests for version parsing and range matching."""
from pipeline.version_utils import (
    aggregate_verdict,
    compare_versions,
    match_version_verdict,
    parse_version,
)


def test_parse_version_basic():
    assert parse_version("3.0.7") == (3, 0, 7)
    assert parse_version("2.4.57") == (2, 4, 57)
    assert parse_version("17.9") == (17, 9)


def test_parse_version_messy():
    assert parse_version("1.1.1w") == (1, 1, 1)  # trailing letter dropped
    assert parse_version("2024.001") == (2024, 1)


def test_parse_version_non_comparable():
    for v in ["Current", "Latest", "", None, "n/a", "*"]:
        assert parse_version(v) is None


def test_compare_versions_padding():
    assert compare_versions((3, 0), (3, 0, 0)) == 0
    assert compare_versions((3, 0, 7), (3, 0, 8)) == -1
    assert compare_versions((17, 10), (17, 9)) == 1


def test_in_range_inclusive_start_exclusive_end():
    m = {
        "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "3.0.0",
        "versionEndExcluding": "3.0.8",
    }
    assert match_version_verdict("3.0.7", m) == "in_range"
    assert match_version_verdict("3.0.0", m) == "in_range"
    assert match_version_verdict("3.0.8", m) == "out_of_range"  # exclusive end
    assert match_version_verdict("2.9.0", m) == "out_of_range"


def test_unknown_version_is_never_out_of_range():
    m = {
        "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "3.0.0",
        "versionEndExcluding": "3.0.8",
    }
    assert match_version_verdict("Latest", m) == "version_unknown"


def test_wildcard_no_bounds_is_all_versions():
    m = {"criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"}
    assert match_version_verdict("2.4.57", m) == "all_versions"
    assert match_version_verdict("Latest", m) == "all_versions"


def test_explicit_cpe_version():
    m = {"criteria": "cpe:2.3:a:openssl:openssl:3.0.7:*:*:*:*:*:*:*"}
    assert match_version_verdict("3.0.7", m) == "in_range"
    assert match_version_verdict("3.0.8", m) == "out_of_range"


def test_aggregate_in_range_beats_out_of_range():
    in_m = {
        "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "3.0.0",
        "versionEndExcluding": "3.0.8",
    }
    out_m = {
        "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "1.1.1",
        "versionEndExcluding": "1.1.1w",
    }
    verdict, label = aggregate_verdict("3.0.7", [out_m, in_m])
    assert verdict == "in_range"
    assert "3.0.0" in label


def test_aggregate_all_out_is_out():
    out_m = {
        "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "1.1.1",
        "versionEndExcluding": "1.1.1w",
    }
    verdict, _ = aggregate_verdict("3.0.7", [out_m])
    assert verdict == "out_of_range"
