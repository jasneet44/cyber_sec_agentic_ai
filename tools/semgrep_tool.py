"""
Semgrep tool for the Python static-analysis agent.

Runs semgrep against a target path with the security-focused rulesets and
returns a list of normalized Finding dicts. Designed to be registered as
an ADK FunctionTool — see agents/python_analysis_agent.py.
"""

import json
import subprocess
from typing import List, Optional

from .schema import Finding, normalize_severity
from .tool_registry import EXTENSION_LANGUAGE_MAP
from pathlib import Path as _Path

# Default semgrep config: combine the general Python pack with the
# security-audit pack (eval/exec detection, command injection, weak
# crypto, hardcoded secrets, etc). p/python alone is correctness-focused
# and will miss most of what a security agent cares about. Comma-separated
# configs are merged by semgrep into one ruleset run.
DEFAULT_CONFIGS = ["p/python", "p/security-audit"]


def _read_snippet(file_path: str, start_line: int, end_line: int, context: int = 1) -> str:
    """
    Read the actual source lines for a finding directly from disk, with
    one line of context before/after, formatted like 'LINE_NO<TAB>code'.

    We do this instead of trusting semgrep's extra.lines field because
    semgrep's registry redacts matched code ('requires login') for some
    rule packs (e.g. p/security-audit) when not authenticated. Reading
    straight from the file sidesteps that entirely and is what bandit's
    output already does natively.
    """
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return ""

    lo = max(0, start_line - 1 - context)
    hi = min(len(lines), end_line + context)
    return "".join(f"{i + 1}\t{lines[i]}" for i in range(lo, hi)).rstrip("\n")


def run_semgrep(target_path: str, configs: Optional[List[str]] = None, timeout_sec: int = 300) -> List[dict]:
    """
    Run semgrep on target_path and return normalized findings.

    Args:
        target_path: file or directory to scan.
        configs: list of semgrep ruleset/registry ids, e.g. ["p/python", "p/security-audit"].
                 Defaults to DEFAULT_CONFIGS. Each one becomes a separate
                 --config flag — semgrep does NOT accept a comma-joined
                 single value, that gets treated as one (invalid) registry id.
        timeout_sec: hard timeout for the subprocess.

    Returns:
        List of Finding.to_dict() — NOT raw semgrep JSON. Each dict has:
        tool, rule_id, title, severity, confidence, file, line, end_line,
        snippet, message, cwe, id.

    Raises:
        RuntimeError if semgrep is not installed or the scan itself errors
        (as opposed to "ran fine, found 0 issues", which returns []).
    """
    configs = configs or DEFAULT_CONFIGS
    config_args = []
    for c in configs:
        config_args += ["--config", c]

    try:
        proc = subprocess.run(
            [
                "semgrep",
                *config_args,
                "--json",
                "--quiet",
                "--timeout", str(timeout_sec),
                target_path,
            ],
            capture_output=True,
            text=True,
            timeout=timeout_sec + 10,
        )
    except FileNotFoundError:
        raise RuntimeError(
            "semgrep is not installed or not on PATH. Install with: pip install semgrep"
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"semgrep scan of {target_path} exceeded {timeout_sec}s")

    # semgrep's normal exit codes are 0 (no findings) and 1 (findings
    # found) — anything else means it crashed/errored before it could
    # scan, and stdout will be empty. Treat that as a real failure
    # instead of silently reporting 0 findings.
    if proc.returncode not in (0, 1):
        raise RuntimeError(
            f"semgrep exited with code {proc.returncode}, did not complete a scan:\n"
            f"{proc.stderr[-1000:]}"
        )

    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        raise RuntimeError(f"semgrep produced unparseable output: {proc.stderr[:500]}")

    findings = []
    for result in payload.get("results", []):
        extra = result.get("extra", {})
        metadata = extra.get("metadata", {})

        cwe_raw = metadata.get("cwe", [])
        if isinstance(cwe_raw, str):
            cwe_raw = [cwe_raw]
        # semgrep cwe entries look like "CWE-78: OS Command Injection" — keep just the id
        cwe = [c.split(":")[0].strip() for c in cwe_raw]

        start = result.get("start", {})
        end = result.get("end", {})
        file_path = result.get("path", target_path)
        start_line = start.get("line", 0)
        end_line = end.get("line", start_line)

        findings.append(
            Finding(
                tool="semgrep",
                rule_id=result.get("check_id", "unknown"),
                title=metadata.get("shortlink") or result.get("check_id", "unknown"),
                severity=normalize_severity(extra.get("severity", "WARNING")),
                confidence=metadata.get("confidence"),
                file=file_path,
                line=start_line,
                end_line=end_line,
                snippet=_read_snippet(file_path, start_line, end_line),
                message=extra.get("message", ""),
                cwe=cwe,
                language=EXTENSION_LANGUAGE_MAP.get(_Path(file_path).suffix.lower(), "unknown"),
            ).to_dict()
        )

    return findings