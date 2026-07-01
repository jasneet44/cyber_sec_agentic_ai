"""
Fetches official CVSS scores from the National Vulnerability Database
(NVD) for specific CVE IDs. This only makes sense for CVE IDs we're
actually confident about — trivy's findings (real precise package
matches) and the exploit-db examples cve_mapping_agent already found
(each one is a real CVE, even though the *match to the scanned code* is
illustrative — the CVE itself and its CVSS score are real).

Rate limits (per NVD's published policy): ~5 requests/30s without an API
key, ~50 requests/30s with one. Get a free key (instant signup, no cost):
https://nvd.nist.gov/developers/request-an-api-key

NOT YET VALIDATED against the live API — built from NVD's documented
CVE API 2.0 schema. Same "build then test for real" pattern as trivy.
"""

import time
from typing import Dict, List, Optional

import httpx

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Without a key: stay safely under ~5 req/30s -> 6.5s/request.
# With a key: stay safely under ~50 req/30s -> 0.7s/request.
DELAY_NO_KEY = 6.5
DELAY_WITH_KEY = 0.7


def get_cvss_score(cve_id: str, api_key: Optional[str] = None, timeout_sec: int = 30) -> dict:
    """
    Fetch the official CVSS base score/severity/vector for one CVE.

    Args:
        cve_id: e.g. "CVE-2018-18074".
        api_key: optional NVD API key (raises the rate limit ~10x).
        timeout_sec: HTTP request timeout.

    Returns:
        dict with cve_id, cvss_version, base_score, base_severity, vector
        — or cve_id + "error" if not found / no CVSS data available.
        Prefers CVSS v3.1, falls back to v3.0, then v2 if that's all NVD has.
    """
    headers = {"apiKey": api_key} if api_key else {}
    try:
        resp = httpx.get(
            NVD_API_BASE,
            params={"cveId": cve_id},
            headers=headers,
            timeout=timeout_sec,
        )
        resp.raise_for_status()
    except httpx.HTTPError as e:
        return {"cve_id": cve_id, "error": str(e)}

    data = resp.json()
    vulnerabilities = data.get("vulnerabilities", [])
    if not vulnerabilities:
        return {"cve_id": cve_id, "error": "not found in NVD"}

    cve = vulnerabilities[0].get("cve", {})
    metrics = cve.get("metrics", {})

    for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_key)
        if entries:
            cvss_data = entries[0].get("cvssData", {})
            return {
                "cve_id": cve_id,
                "cvss_version": metric_key.replace("cvssMetric", ""),
                "base_score": cvss_data.get("baseScore"),
                "base_severity": cvss_data.get("baseSeverity") or entries[0].get("baseSeverity"),
                "vector": cvss_data.get("vectorString"),
            }

    return {"cve_id": cve_id, "error": "no CVSS metrics available for this CVE"}


def get_cvss_scores_bulk(cve_ids: List[str], api_key: Optional[str] = None) -> Dict[str, dict]:
    """
    Fetch CVSS scores for multiple CVEs, respecting NVD's rate limit with
    a delay between requests. For 100+ CVE IDs without an API key, this
    will take several minutes — get a free key to cut that to roughly
    a tenth of the time. See module docstring for the signup link.

    Args:
        cve_ids: list of CVE id strings. Duplicates are only fetched once.
        api_key: optional NVD API key.

    Returns:
        dict mapping each cve_id -> get_cvss_score() result.
    """
    delay = DELAY_WITH_KEY if api_key else DELAY_NO_KEY
    unique_ids = list(dict.fromkeys(cve_ids))  # dedup, preserve order

    results: Dict[str, dict] = {}
    for i, cve_id in enumerate(unique_ids):
        results[cve_id] = get_cvss_score(cve_id, api_key=api_key)
        if i < len(unique_ids) - 1:
            time.sleep(delay)

    return results