"""
Python static-analysis agent.

Wraps semgrep + bandit as ADK tools. Each tool writes its full findings
(file/line/snippet included) into session state under "findings" — that's
the "agent memory" the CVE-mapping and remediation agents will read from
later. The LLM only ever sees a compact summary back from the tool call
(counts by severity), not the full finding payload, to keep context usage
sane on longer scans.

NOTE on the model wiring:
This agent currently points at MODEL_NAME via LiteLlm against your vLLM
endpoint. Until the tool-calling wrapper (item 1 from our plan) is in
place, the underlying model has no structured way to emit a tool call, so
`root_agent.run(...)` will likely fail or hallucinate a tool invocation in
plain text instead of actually calling scan_with_semgrep/scan_with_bandit.
You can still validate the tool logic itself directly — see
test_tools_standalone.py, which calls run_semgrep/run_bandit with no LLM
involved at all.
"""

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
    (injection, insecure deserialization, weak crypto usage, etc.)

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
    use of eval/exec, insecure subprocess calls, weak SSL/TLS config, etc.)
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
