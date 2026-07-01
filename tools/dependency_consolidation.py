"""
Trivy emits ONE finding per CVE — a package with 14 known CVEs (like
Pillow 6.2.0 in the test data) produces 14 separate findings, all with
the identical fix ("upgrade this package"). This module groups those
back into one consolidated finding per package, listing every CVE it
resolves, so remediation says "upgrade to X" once instead of 14 times.

Only applies to trivy's manifest-scope findings — semgrep/bandit's
source-code findings (each tied to a distinct file/line) are left as-is;
those are genuinely separate issues, not duplicates.
"""

import re
from collections import defaultdict
from typing import List

from .schema import Finding

FIX_VERSION_PATTERN = re.compile(r"fix available:\s*([^.]+)\.")

# Crude but sufficient version ordering for typical semver-ish strings
# (e.g. "2.2.4", "1.11.23"). Falls back to string comparison if parsing fails.
def _version_key(v: str):
    try:
        return tuple(int(p) for p in v.strip().split("."))
    except ValueError:
        return (v.strip(),)


def _best_fix_version(messages: List[str]) -> str:
    """Pull every 'fix available: x, y, z' list across a group of findings and pick the highest version mentioned."""
    candidates = []
    for msg in messages:
        match = FIX_VERSION_PATTERN.search(msg)
        if match:
            candidates.extend(v.strip() for v in match.group(1).split(","))
    if not candidates:
        return "(see individual CVE for fix version)"
    try:
        return max(candidates, key=_version_key)
    except TypeError:
        return candidates[-1]


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def consolidate_trivy_findings(findings: List[dict]) -> List[dict]:
    """
    Group trivy findings by (file, package, installed_version) and merge
    each group into a single finding summarizing all CVEs that affect it.

    Args:
        findings: list of Finding dicts — mix of tools is fine, only
                  tool=="trivy" entries are grouped; everything else
                  passes through unchanged.

    Returns:
        New list: non-trivy findings unchanged, trivy findings replaced
        by one consolidated entry per package.
    """
    trivy = [f for f in findings if f.get("tool") == "trivy"]
    other = [f for f in findings if f.get("tool") != "trivy"]

    groups = defaultdict(list)
    for f in trivy:
        # snippet is "pkgname@installed_version" per trivy_tool.py
        groups[(f["file"], f["snippet"])].append(f)

    consolidated = []
    for (file_path, pkg_snippet), group in groups.items():
        cve_ids = sorted({cve for f in group for cve in (f.get("cve_ids") or [])})
        cwe_ids = sorted({cwe for f in group for cwe in (f.get("cwe") or [])})
        worst_severity = max(group, key=lambda f: SEVERITY_RANK.get(f["severity"], 0))["severity"]
        fix_version = _best_fix_version([f.get("message", "") for f in group])
        pkg_name = pkg_snippet.split("@")[0] if "@" in pkg_snippet else pkg_snippet

        consolidated.append(
            Finding(
                tool="trivy",
                rule_id=f"{pkg_name}-consolidated",
                title=f"{pkg_name}: {len(cve_ids)} known CVE(s) in installed version",
                severity=worst_severity,
                confidence=None,
                file=file_path,
                line=0,
                end_line=0,
                snippet=pkg_snippet,
                message=(
                    f"{pkg_name} has {len(cve_ids)} known vulnerabilities at the "
                    f"installed version. Upgrade to {fix_version} or later to "
                    f"resolve all of them."
                ),
                cwe=cwe_ids,
                language=group[0].get("language", "unknown"),
                cve_ids=cve_ids,
            ).to_dict()
        )

    return other + consolidated