"""
Lightweight file-based persistence for findings and CVE context.

Why this exists: each `adk run <agent>` invocation starts a fresh
in-memory session, so tool_context.state from the static-analysis agent's
run is gone by the time you separately run the CVE-mapping or remediation
agent. Until these are wired together as sub_agents under one orchestrator
(a later step), this JSON-file store is the bridge between separate runs.

Each agent still also writes to tool_context.state for within-session use
(and so the LLM's own immediate turn behaves normally) — this is an
additional layer underneath that persists to disk.
"""

import json
from pathlib import Path
from typing import Dict, List

MEMORY_DIR = Path(__file__).resolve().parent.parent / ".agent_memory"
FINDINGS_PATH = MEMORY_DIR / "findings.json"
CVE_CONTEXT_PATH = MEMORY_DIR / "cve_context.json"
CVSS_SCORES_PATH = MEMORY_DIR / "cvss_scores.json"


def _ensure_dir() -> None:
    MEMORY_DIR.mkdir(parents=True, exist_ok=True)


def read_findings() -> List[dict]:
    if not FINDINGS_PATH.exists():
        return []
    return json.loads(FINDINGS_PATH.read_text(encoding="utf-8"))


def append_findings(new_findings: List[dict]) -> List[dict]:
    """
    Merge new findings into the persisted store, deduped by the Finding
    fingerprint id (re-scanning the same code won't create duplicates).
    Returns the full updated list.
    """
    _ensure_dir()
    by_id = {f["id"]: f for f in read_findings()}
    for f in new_findings:
        by_id[f["id"]] = f
    merged = list(by_id.values())
    FINDINGS_PATH.write_text(json.dumps(merged, indent=2), encoding="utf-8")
    return merged


def read_cve_context() -> Dict[str, dict]:
    if not CVE_CONTEXT_PATH.exists():
        return {}
    return json.loads(CVE_CONTEXT_PATH.read_text(encoding="utf-8"))


def write_cve_context(cwe_id: str, data: dict) -> Dict[str, dict]:
    _ensure_dir()
    context = read_cve_context()
    context[cwe_id] = data
    CVE_CONTEXT_PATH.write_text(json.dumps(context, indent=2), encoding="utf-8")
    return context


def read_cvss_scores() -> Dict[str, dict]:
    if not CVSS_SCORES_PATH.exists():
        return {}
    return json.loads(CVSS_SCORES_PATH.read_text(encoding="utf-8"))


def write_cvss_scores(new_scores: Dict[str, dict]) -> Dict[str, dict]:
    """Merge new CVE->CVSS results into the persisted store."""
    _ensure_dir()
    existing = read_cvss_scores()
    existing.update(new_scores)
    CVSS_SCORES_PATH.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    return existing


def clear_memory() -> None:
    """Useful when testing — wipes all stores so a fresh scan starts clean."""
    if FINDINGS_PATH.exists():
        FINDINGS_PATH.unlink()
    if CVE_CONTEXT_PATH.exists():
        CVE_CONTEXT_PATH.unlink()
    if CVSS_SCORES_PATH.exists():
        CVSS_SCORES_PATH.unlink()