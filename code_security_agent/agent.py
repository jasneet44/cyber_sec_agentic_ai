"""
Multi-language repo scanning agent. Has exactly ONE tool — run_repo_scan
— which internally dispatches to whichever of the 5 scanners apply,
based on languages actually detected in the repo. That dispatch logic is
deterministic (tool_registry.py / scan_orchestrator.py), not an LLM
decision — this agent's only real job is calling that one tool and
reporting the result clearly.

This replaces python_static_analysis_agent (which only ever called
semgrep+bandit on a single Python file). Delete that folder once this is
verified working — keeping both around risks confusion about which one
cve_mapping_agent/remediation_agent's findings actually came from (they
don't care, since both read the same normalized findings store, but you
will care when debugging).

Run from the project root:
    adk run code_security_agent
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from google.adk.agents import Agent
from google.adk.tools.tool_context import ToolContext

from tools.scan_orchestrator import run_repo_scan
from tools.manual_tool_calling_llm import ManualToolCallingVllm

MODEL_NAME = "manual-tool-vllm/Qwen/Qwen3.6-27B-FP8"
API_BASE = "http://192.168.175.106:8000/v1"
SERVED_MODEL_NAME = "Qwen/Qwen3.6-27B-FP8"


def scan_repository(repo_path: str, tool_context: ToolContext) -> dict:
    """
    Scan an entire repository for security issues. Automatically detects
    which languages are present and runs only the tools that support
    them — semgrep/bandit for source code, trivy for dependency
    manifests, codeql/joern where languages support them (currently
    unimplemented, will show up as skipped with a reason).

    Args:
        repo_path: path to the repository root to scan.

    Returns:
        dict with languages_detected, tools_run, tools_skipped (with
        reasons), total_findings, by_severity. Full per-finding detail is
        stored in memory for the CVE-mapping/remediation agents — not
        returned here to keep this summary small regardless of repo size.
    """
    result = run_repo_scan(repo_path)
    tool_context.state["last_scan_summary"] = result
    return result


root_agent = Agent(
    name="code_security_agent",
    model=ManualToolCallingVllm(
        model=MODEL_NAME,
        api_base=API_BASE,
        served_model_name=SERVED_MODEL_NAME,
    ),
    description="Scans a multi-language repository for security issues using whichever tools apply.",
    instruction=(
        "You scan repositories for security issues. Call scan_repository "
        "with the path the user gives you. Report: which languages were "
        "detected, which tools actually ran, which tools were skipped "
        "and why (e.g. not installed, or not yet implemented), total "
        "findings, and the severity breakdown. Do not invent findings or "
        "tools that weren't in the result. Do not attempt remediation "
        "yourself — that's a separate agent's job."
    ),
    tools=[scan_repository],
)