"""
Walks a repository and groups source files by detected language, using
the extension map in tool_registry.py. This is what lets the orchestrator
know "this repo has Python and Go files" before deciding which tools to run.

Deliberately simple (extension-based) rather than using a heavier
detection library — good enough for dispatching tools, not meant to be a
precise linguistic analysis. Easy to swap for something like
github-linguist later if extension-based detection proves too coarse
(e.g. misclassifying generated files, vendored code, etc.).
"""

import os
from collections import defaultdict
from pathlib import Path
from typing import Dict, List

from .tool_registry import EXTENSION_LANGUAGE_MAP

# Directories to skip entirely — vendored/generated code would otherwise
# flood findings with noise that isn't the user's own code.
SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "venv-scan", "venv-agent",
    "__pycache__", ".agent_memory", "dist", "build", "vendor",
    ".mypy_cache", ".pytest_cache",
}


def detect_languages(repo_path: str) -> Dict[str, List[str]]:
    """
    Walk repo_path and group files by language.

    Args:
        repo_path: root directory to scan.

    Returns:
        dict mapping language name -> list of file paths (relative to
        repo_path isn't enforced; paths are as-walked, typically absolute
        if repo_path was absolute). Languages with zero matching files
        are omitted entirely.
    """
    by_language: Dict[str, List[str]] = defaultdict(list)

    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for filename in files:
            ext = Path(filename).suffix.lower()
            language = EXTENSION_LANGUAGE_MAP.get(ext)
            if language:
                by_language[language].append(os.path.join(root, filename))

    return dict(by_language)