"""Pytest config: make the backend package importable and provide fixtures."""
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))


def _cve(cve_id, vendor, product, part="a", base=9.8, cwe="CWE-787", cpe_match=None):
    """Build a minimal FKIE/NVD-2.0-shaped CVE record for tests."""
    match = cpe_match or {"criteria": f"cpe:2.3:{part}:{vendor}:{product}:*:*:*:*:*:*:*:*"}
    return {
        "id": cve_id,
        "published": "2025-03-01T00:00:00",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": f"{vendor} {product} flaw."}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": base}}]},
        "weaknesses": [{"description": [{"lang": "en", "value": cwe}]}],
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [match]}]}],
        "references": [{"url": f"https://nvd.nist.gov/vuln/detail/{cve_id}", "tags": ["Patch"]}],
    }


@pytest.fixture
def sample_cves():
    return [
        # OpenSSL affected only in 3.0.0 - 3.0.8
        _cve(
            "CVE-2025-0001", "openssl", "openssl",
            cpe_match={
                "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "3.0.0",
                "versionEndExcluding": "3.0.8",
            },
        ),
        # OpenSSL affected only in 1.1.1 line (out of range for 3.0.7)
        _cve(
            "CVE-2025-0002", "openssl", "openssl",
            cpe_match={
                "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "1.1.1",
                "versionEndExcluding": "1.1.1w",
            },
        ),
        # Apache, all versions (wildcard, no bounds)
        _cve("CVE-2025-0003", "apache", "http_server", base=7.5, cwe="CWE-79"),
        # Cisco, unrelated product (should not match openssl/apache assets)
        _cve("CVE-2025-0004", "cisco", "ios_xe", part="o", base=8.1),
    ]


@pytest.fixture
def kev_set():
    return {"CVE-2025-0003"}


@pytest.fixture
def epss_map():
    return {
        "CVE-2025-0001": {"epss": 0.42, "percentile": 0.97},
        "CVE-2025-0002": {"epss": 0.01, "percentile": 0.30},
        "CVE-2025-0003": {"epss": 0.88, "percentile": 0.99},
        "CVE-2025-0004": {"epss": 0.05, "percentile": 0.50},
    }
