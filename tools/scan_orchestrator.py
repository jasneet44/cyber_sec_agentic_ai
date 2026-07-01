"""
Deterministic scan dispatcher. Given a repo path:
  1. Detect which languages are present (language_detection.py)
  2. Look up which of the 5 tools support each language (tool_registry.py)
  3. Run each applicable tool, normalize results into Finding, persist
  4. Return a summary

Deliberately NOT an LLM decision — "does semgrep support Go" is a fact,
not a judgment call, so this whole dispatch is plain Python. The agent
wrapping this only calls run_repo_scan() once and reports the result;
it doesn't reason about which tool goes where.
"""

from typing import Dict, List

from . import memory_store
from .language_detection import detect_languages
from .tool_registry import (
    LANGUAGE_TOOL_MAP,
    MANIFEST_SCOPE_TOOLS,
    tools_for_language,
)
from .semgrep_tool import run_semgrep
from .bandit_tool import run_bandit
from .trivy_tool import run_trivy
from .codeql_tool import run_codeql
from .joern_tool import run_joern
from .dependency_consolidation import consolidate_trivy_findings

# Semgrep covers multiple languages via different registry packs — combine
# only the packs relevant to languages actually detected in the repo,
# rather than always using the Python-only default.
LANGUAGE_SEMGREP_PACKS = {
    "python": "p/python",
    "javascript": "p/javascript",
    "typescript": "p/typescript",
    "go": "p/golang",
    "java": "p/java",
    "ruby": "p/ruby",
    "c": "p/c",
    "cpp": "p/cpp",
}


def _run_semgrep_for_languages(repo_path: str, languages: List[str]) -> List[dict]:
    configs = ["p/security-audit"]  # always include the cross-language security pack
    for lang in languages:
        pack = LANGUAGE_SEMGREP_PACKS.get(lang)
        if pack and pack not in configs:
            configs.append(pack)
    return run_semgrep(repo_path, configs=configs)


def run_repo_scan(repo_path: str) -> dict:
    """
    Scan an entire repository with whichever of the 5 tools apply,
    automatically chosen based on detected languages.

    Args:
        repo_path: root directory of the repo to scan.

    Returns:
        dict summary: languages_detected, tools_run, tools_skipped (with
        reasons), total_findings, by_severity. Full finding detail is
        persisted via memory_store, not returned here (keeps this
        summary small regardless of repo size).
    """
    languages_present = detect_languages(repo_path)  # {language: [files]}
    language_names = list(languages_present.keys())

    all_findings: List[dict] = []
    tools_run: List[str] = []
    tools_skipped: Dict[str, str] = {}

    # --- manifest-scope tools: run once, regardless of source language ---
    if "trivy" in MANIFEST_SCOPE_TOOLS:
        try:
            all_findings.extend(run_trivy(repo_path))
            tools_run.append("trivy")
        except RuntimeError as e:
            tools_skipped["trivy"] = str(e)

    # --- source-scope tools: union of tools supporting any detected language ---
    applicable_tools = set()
    for lang in language_names:
        applicable_tools |= tools_for_language(lang)

    if "semgrep" in applicable_tools:
        try:
            all_findings.extend(_run_semgrep_for_languages(repo_path, language_names))
            tools_run.append("semgrep")
        except RuntimeError as e:
            tools_skipped["semgrep"] = str(e)

    if "bandit" in applicable_tools:
        try:
            all_findings.extend(run_bandit(repo_path))
            tools_run.append("bandit")
        except RuntimeError as e:
            tools_skipped["bandit"] = str(e)

    if "codeql" in applicable_tools:
        try:
            for lang in language_names:
                if "codeql" in tools_for_language(lang):
                    all_findings.extend(run_codeql(repo_path, lang))
            tools_run.append("codeql")
        except NotImplementedError as e:
            tools_skipped["codeql"] = str(e)

    if "joern" in applicable_tools:
        try:
            for lang in language_names:
                if "joern" in tools_for_language(lang):
                    all_findings.extend(run_joern(repo_path, lang))
            tools_run.append("joern")
        except NotImplementedError as e:
            tools_skipped["joern"] = str(e)

    # Trivy emits one finding per CVE — collapse into one finding per
    # package so remediation says "upgrade to X" once instead of N times.
    all_findings = consolidate_trivy_findings(all_findings)

    memory_store.append_findings(all_findings)

    by_severity: Dict[str, int] = {}
    for f in all_findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1

    return {
        "languages_detected": {lang: len(files) for lang, files in languages_present.items()},
        "tools_run": tools_run,
        "tools_skipped": tools_skipped,
        "total_findings": len(all_findings),
        "by_severity": by_severity,
    }