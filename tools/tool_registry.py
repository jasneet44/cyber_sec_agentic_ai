"""
Central registry mapping languages to the tools capable of scanning them.

This is deliberately a plain data table, not an LLM decision — "does
semgrep support Go" is a fact, not a judgment call. The orchestrator
(scan_orchestrator.py) uses this to pick which tools to run automatically
based on what's actually in the repo.

SCOPE matters because the 5 tools don't all operate the same way:
  - "source": scans source code patterns, needs language-specific files
    (semgrep, bandit, codeql, joern)
  - "manifest": scans dependency manifests/lockfiles for known-CVE
    packages, doesn't care about source language at all (trivy)

So trivy isn't really "assigned per language" — it runs once against the
whole repo's manifests (package.json, requirements.txt, go.mod, etc.)
regardless of which languages are present.
"""

from typing import Dict, List, Set

# language -> set of tool names that support it (for "source" scope tools)
LANGUAGE_TOOL_MAP: Dict[str, Set[str]] = {
    "python": {"semgrep", "bandit", "codeql", "joern"},
    "javascript": {"semgrep", "codeql"},
    "typescript": {"semgrep", "codeql"},
    "go": {"semgrep", "codeql"},
    "java": {"semgrep", "codeql", "joern"},
    "c": {"semgrep", "codeql", "joern"},
    "cpp": {"semgrep", "codeql", "joern"},
    "ruby": {"semgrep", "codeql"},
    "csharp": {"codeql"},
    "kotlin": {"codeql"},
    "swift": {"codeql"},
}

# File extension -> language name, used by language_detection.py
EXTENSION_LANGUAGE_MAP: Dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".rb": "ruby",
    ".cs": "csharp",
    ".kt": "kotlin",
    ".swift": "swift",
}

# Tools whose scope is "manifest" run once per repo regardless of language,
# rather than being dispatched per detected language like source-scope tools.
MANIFEST_SCOPE_TOOLS: Set[str] = {"trivy"}

# Tools whose scope is "source" need per-language dispatch via LANGUAGE_TOOL_MAP.
SOURCE_SCOPE_TOOLS: Set[str] = {"semgrep", "bandit", "codeql", "joern"}


def tools_for_language(language: str) -> Set[str]:
    """Which source-scope tools support this language. Empty set if none registered."""
    return LANGUAGE_TOOL_MAP.get(language, set())


def languages_for_tool(tool_name: str) -> List[str]:
    """Reverse lookup — which languages a given tool covers."""
    return [lang for lang, tools in LANGUAGE_TOOL_MAP.items() if tool_name in tools]