"""
Run this directly to sanity-check the semgrep/bandit tool wrappers
without involving ADK or any LLM. Useful right now, while tool-calling
on the vLLM server isn't wired up yet.

Usage:
    cd agent_trial
    pip install semgrep bandit          # if not already installed
    python -m test_tools_standalone
    # or target a different path:
    python -m test_tools_standalone path/to/your/code
"""

import json
import sys
from pathlib import Path

from tools import run_semgrep, run_bandit


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else str(
        Path(__file__).parent / "test_samples" / "vulnerable_sample.py"
    )

    print(f"Scanning: {target}\n")

    print("=" * 60)
    print("SEMGREP")
    print("=" * 60)
    try:
        semgrep_findings = run_semgrep(target)
        print(f"{len(semgrep_findings)} finding(s)\n")
        print(json.dumps(semgrep_findings, indent=2))
    except RuntimeError as e:
        semgrep_findings = []
        print(f"SKIPPED: {e}")

    print("\n" + "=" * 60)
    print("BANDIT")
    print("=" * 60)
    try:
        bandit_findings = run_bandit(target)
        print(f"{len(bandit_findings)} finding(s)\n")
        print(json.dumps(bandit_findings, indent=2))
    except RuntimeError as e:
        bandit_findings = []
        print(f"SKIPPED: {e}")

    total = len(semgrep_findings) + len(bandit_findings)
    print(f"\nTotal findings across both tools: {total}")
    if total == 0:
        print(
            "If this is unexpectedly zero and neither tool was SKIPPED above, "
            "double-check the target path and that vulnerable_sample.py "
            "wasn't already 'fixed' by something."
        )


if __name__ == "__main__":
    main()
