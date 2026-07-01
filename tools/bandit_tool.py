"""
Bandit tool for the Python static-analysis agent.

Runs bandit against a target path and returns a list of normalized
Finding dicts in the same shape as semgrep_tool.run_semgrep, so the rest
of the pipeline (memory storage, CVE mapping, remediation) is tool-agnostic.
"""

import json
import subprocess
from typing import List

from .schema import Finding, normalize_severity


def run_bandit(target_path: str, timeout_sec: int = 300) -> List[dict]:
    """
    Run bandit recursively on target_path and return normalized findings.

    Args:
        target_path: file or directory to scan.
        timeout_sec: hard timeout for the subprocess.

    Returns:
        List of Finding.to_dict(), same shape as run_semgrep's output.

    Raises:
        RuntimeError if bandit is not installed or output can't be parsed.
        (Bandit's normal exit code is 1 when it finds issues — that is NOT
        an error and is handled here, not raised.)
    """
    try:
        proc = subprocess.run(
            ["bandit", "-r", target_path, "-f", "json", "-q"],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except FileNotFoundError:
        raise RuntimeError(
            "bandit is not installed or not on PATH. Install with: pip install bandit"
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"bandit scan of {target_path} exceeded {timeout_sec}s")

    # Bandit exit codes: 0 = no issues, 1 = issues found, 2+ = real error.
    # Either way, if there's valid JSON on stdout, trust it.
    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        raise RuntimeError(f"bandit produced unparseable output: {proc.stderr[:500]}")

    findings = []
    for result in payload.get("results", []):
        cwe_info = result.get("issue_cwe") or {}
        cwe = [f"CWE-{cwe_info['id']}"] if cwe_info.get("id") else []

        line_range = result.get("line_range") or [result.get("line_number", 0)]

        findings.append(
            Finding(
                tool="bandit",
                rule_id=result.get("test_id", "unknown"),
                title=result.get("test_name", "unknown"),
                severity=normalize_severity(result.get("issue_severity", "MEDIUM")),
                confidence=result.get("issue_confidence"),
                file=result.get("filename", target_path),
                line=line_range[0],
                end_line=line_range[-1],
                snippet=(result.get("code") or "").rstrip("\n"),
                message=result.get("issue_text", ""),
                cwe=cwe,
                language="python",
            ).to_dict()
        )

    return findings