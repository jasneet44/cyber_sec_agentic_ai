"""
Python static-analysis agent — ADK discovers this file by its exact name
(agent.py) inside this folder, per ADK's convention: each agent lives in
its own subdirectory of the project root, containing __init__.py + agent.py.

Run from the project root (the parent of this folder):
    adk web
    # or
    adk run code_security_agent
"""

import sys
from pathlib import Path

# Make the sibling tools/ package importable regardless of how/where adk's
# entry point sets sys.path. This explicitly adds the project root (the
# parent of this agent folder) so `from tools import ...` always resolves.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from google.adk.agents import Agent
from google.adk.models.lite_llm import LiteLlm
from google.adk.tools.tool_context import ToolContext

from tools import run_semgrep, run_bandit

MODEL_NAME = "hosted_vllm/Qwen/Qwen3.6-27B-FP8"
API_BASE = "http://192.168.175.106:8000/v1"


def _summarize(findings: list) -> dict:
    by_severity = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
    return {"total_findings": len(findings), "by_severity": by_severity}


def scan_with_semgrep(target_path: str, tool_context: ToolContext) -> dict:
    """
    Run semgrep static analysis against a Python file or directory.

    Use this for general code-quality and security pattern issues
    (injection, insecure deserialization, weak crypto usage, etc).

    Args:
        target_path: absolute or relative path to the file or directory to scan.

    Returns:
        A summary dict with total_findings and a breakdown by severity.
        Full per-finding detail (file, line, snippet, message, CWE) is
        stored in session memory under the "findings" key for downstream
        agents — it is not returned here to save context.
    """
    try:
        findings = run_semgrep(target_path)
    except RuntimeError as e:
        return {"error": str(e)}

    existing = tool_context.state.get("findings", [])
    tool_context.state["findings"] = existing + findings

    return {"tool": "semgrep", **_summarize(findings)}


def scan_with_bandit(target_path: str, tool_context: ToolContext) -> dict:
    """
    Run bandit static analysis against a Python file or directory.

    Use this for Python-specific security issues (hardcoded credentials,
    use of eval/exec, insecure subprocess calls, weak SSL/TLS config, etc).
    Complementary to semgrep, not a replacement — run both.

    Args:
        target_path: absolute or relative path to the file or directory to scan.

    Returns:
        A summary dict with total_findings and a breakdown by severity.
        Full per-finding detail is stored in session memory under the
        "findings" key for downstream agents.
    """
    try:
        findings = run_bandit(target_path)
    except RuntimeError as e:
        return {"error": str(e)}

    existing = tool_context.state.get("findings", [])
    tool_context.state["findings"] = existing + findings

    return {"tool": "bandit", **_summarize(findings)}


root_agent = Agent(
    name="code_security_agent",
    model=LiteLlm(model=MODEL_NAME, api_base=API_BASE, api_key="not-needed"),
    description="Scans Python code for security issues using semgrep and bandit.",
    instruction=(
        "You are a Python security static-analysis agent. When given a file "
        "or directory path, call BOTH scan_with_semgrep and scan_with_bandit "
        "against it — they catch different issue classes and neither alone "
        "is sufficient. After both tools return, summarize the findings for "
        "the user: total count, breakdown by severity, and call out anything "
        "marked 'high' or 'critical' by name. Do not invent findings that "
        "the tools did not report. Do not attempt to fix anything yourself; "
        "remediation is handled by a separate agent."
    ),
    tools=[scan_with_semgrep, scan_with_bandit],
)