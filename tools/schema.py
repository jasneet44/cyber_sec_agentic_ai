"""
Shared data model for normalized static-analysis findings.

Both the semgrep and bandit tools emit findings in this exact shape so that
the CVE-mapping agent and the remediation agent downstream don't need to
know which scanner produced a given result.
"""

from dataclasses import dataclass, asdict, field
from typing import Optional, List
import hashlib


@dataclass
class Finding:
    tool: str                # "semgrep" | "bandit" | "trivy" | "codeql" | "joern"
    rule_id: str              # e.g. "python.lang.security.audit.eval-detected" or "B105"
    title: str                # short human-readable rule name
    severity: str              # normalized: "low" | "medium" | "high" | "critical"
    confidence: Optional[str]  # bandit has this natively; semgrep -> None
    file: str                  # path relative to scan target
    line: int                  # 1-indexed start line
    end_line: int               # 1-indexed end line (== line if single-line)
    snippet: str               # the actual source code lines, verbatim
    message: str               # scanner's explanation of the issue
    cwe: List[str]              # e.g. ["CWE-78"], [] if unknown
    language: str = "unknown"   # e.g. "python", "go" — "manifest" for trivy-style findings not tied to one source file
    cve_ids: List[str] = field(default_factory=list)  # REAL precise CVE match (trivy) — distinct from cve_mapping_agent's illustrative exploit-db examples by CWE category
    # ---- Dependency/SCA-specific fields ----
    package_name: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None

    def fingerprint(self) -> str:
        """
        Stable id for dedup across repeated scans of the same code.
        Deliberately excludes 'message' (wording can change between
        scanner versions) and 'tool' (so the same real issue caught by
        both semgrep and bandit can be deduped/merged upstream if desired).

        File path is normalized (slashes, leading ./) before hashing —
        otherwise the same finding gets a different fingerprint across
        scans just because one run recorded "./foo/bar.py" and another
        recorded "foo\\bar.py" for the identical file.
        """
        normalized_file = self.file.replace("\\", "/").lstrip("./")
        key = f"{self.rule_id}:{normalized_file}:{self.line}:{self.snippet.strip()}"
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["id"] = self.fingerprint()
        return d


# Bandit severities map 1:1. Semgrep's are different strings, normalize both
# into this set so downstream agents (CVE-mapper, remediation) have one
# consistent severity vocabulary.
SEVERITY_NORMALIZE = {
    # bandit
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    # semgrep
    "INFO": "low",
    "WARNING": "medium",
    "ERROR": "high",
    # trivy
    "CRITICAL": "critical",
    "UNKNOWN": "medium",
}


def normalize_severity(raw: str) -> str:
    return SEVERITY_NORMALIZE.get((raw or "").upper(), "medium")