"""
Joern wrapper — NOT YET IMPLEMENTED.

Joern requires a JVM, its own CLI (joern-parse / joern-export or the
Joern Query Language console), and produces a code property graph rather
than a simple findings list — extracting "findings" out of it means
writing actual CPGQL queries, not just parsing a JSON report like the
other tools. Worth its own dedicated session.

Raises NotImplementedError so the orchestrator can record "joern:
skipped, not implemented" rather than crashing the whole scan.
"""

from typing import List


def run_joern(target_path: str, language: str, timeout_sec: int = 600) -> List[dict]:
    raise NotImplementedError(
        "joern integration not built yet — needs CPGQL queries against a "
        "generated code property graph. See module docstring."
    )