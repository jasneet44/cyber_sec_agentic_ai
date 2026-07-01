"""
CodeQL wrapper — NOT YET IMPLEMENTED.

CodeQL is a meaningfully heavier integration than semgrep/bandit/trivy:
it requires building a "CodeQL database" from the source first (for
compiled languages, this means actually compiling the code via CodeQL's
build tracer), THEN running query packs against that database, THEN
parsing SARIF output. That's a multi-step pipeline per language, not a
single CLI call — worth its own dedicated build-and-test session rather
than guessing at it here.

Raises NotImplementedError so the orchestrator can record "codeql:
skipped, not implemented" rather than crashing the whole scan.
"""

from typing import List


def run_codeql(target_path: str, language: str, timeout_sec: int = 600) -> List[dict]:
    raise NotImplementedError(
        "codeql integration not built yet — needs a database-build step "
        "per language before queries can run. See module docstring."
    )