"""
Trivy wrapper — scans dependency manifests/lockfiles (requirements.txt,
package-lock.json, go.mod, pom.xml, etc.) for packages with KNOWN, REAL
CVEs. This is fundamentally different from semgrep/bandit: those flag
generic code patterns (a CWE category); trivy gives a precise match —
"this exact package version IS this exact CVE." That's why Finding now
has a separate cve_ids field, populated here with real confidence.

NOT YET VALIDATED against a real trivy install/output — built from
documented JSON schema, same as semgrep/bandit were before being tested
on real output. Expect to need fixes once tested for real, same pattern
as those two.

Install: https://trivy.dev (e.g. via the install script, or package manager)
"""

import json
import subprocess
from typing import List

from .schema import Finding, normalize_severity

# Maps trivy's package ecosystem "Type" field to a language-ish label for
# Finding.language. Falls back to the raw Type string if not in this map.
ECOSYSTEM_LANGUAGE_MAP = {
    "npm": "javascript",
    "yarn": "javascript",
    "pip": "python",
    "poetry": "python",
    "pipenv": "python",
    "gomod": "go",
    "maven": "java",
    "gradle": "java",
    "bundler": "ruby",
    "nuget": "csharp",
}


def run_trivy(target_path: str, timeout_sec: int = 300) -> List[dict]:
    """
    Run `trivy fs --scanners vuln --format json <target_path>` and return
    normalized findings.

    Args:
        target_path: directory to scan (trivy auto-detects manifest files
                      within it — requirements.txt, package-lock.json, etc).
        timeout_sec: hard timeout for the subprocess.

    Returns:
        List of Finding.to_dict(). Each has a real cve_ids entry (unlike
        semgrep/bandit, which leave cve_ids empty — they only know CWE
        categories, not specific CVEs).

    Raises:
        RuntimeError if trivy isn't installed or the scan errors.
    """
    try:
        proc = subprocess.run(
            [
                "trivy", "fs",
                "--scanners", "vuln",
                "--format", "json",
                "--quiet",
                target_path,
            ],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except FileNotFoundError:
        raise RuntimeError(
            "trivy is not installed or not on PATH. See https://trivy.dev for install instructions."
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"trivy scan of {target_path} exceeded {timeout_sec}s")

    # Unlike semgrep, trivy's default exit code is 0 whether or not
    # vulnerabilities were found (no --exit-code flag set). Any nonzero
    # code here means a real failure, not "findings exist".
    if proc.returncode != 0:
        raise RuntimeError(f"trivy exited with code {proc.returncode}: {proc.stderr[-1000:]}")

    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        raise RuntimeError(f"trivy produced unparseable output: {proc.stderr[:500]}")

    findings = []
    for result in payload.get("Results", []) or []:
        target_file = result.get("Target", target_path)
        ecosystem = result.get("Type", "unknown")
        language = ECOSYSTEM_LANGUAGE_MAP.get(ecosystem, ecosystem)

        for vuln in result.get("Vulnerabilities", []) or []:
            cve_id = vuln.get("VulnerabilityID", "unknown")
            pkg_name = vuln.get("PkgName", "unknown")
            installed = vuln.get("InstalledVersion", "?")
            fixed = vuln.get("FixedVersion") or "no fix available yet"

            findings.append(
                Finding(
                    tool="trivy",
                    rule_id=cve_id,
                    title=vuln.get("Title", cve_id),
                    severity=normalize_severity(vuln.get("Severity", "MEDIUM")),
                    confidence=None,
                    file=target_file,
                    line=0,  # manifest-level finding, not tied to a source line
                    end_line=0,
                    snippet=f"{pkg_name}@{installed}",
                    message=vuln.get("Description", "") or f"{pkg_name} {installed} has a known vulnerability.",
                    cwe=vuln.get("CweIDs", []) or [],
                    language=language,
                    cve_ids=[cve_id] if cve_id != "unknown" else [],
                    package_name=vuln["PkgName"],
                    installed_version=vuln["InstalledVersion"],
                    fixed_version=vuln.get("FixedVersion"),
                ).to_dict()
            )
            # Stash the fix version where the remediation agent can find it
            # without changing the shared schema further.
            findings[-1]["message"] += f" Installed: {installed}, fix available: {fixed}."

    return findings