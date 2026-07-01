"""
Remediation agent. Reads findings (and, if available, exploit-db context)
from memory, and suggests concrete fixes per finding. Does NOT run scans
itself and does NOT need a CVE match to produce a fix — fixes come from
standard secure-coding practice for the finding's CWE/issue type. Any
exploit-db context is used only for severity framing, never as the basis
of the fix itself.

Run from the project root:
    adk run remediation_agent
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from google.adk.agents import Agent
from google.adk.tools.tool_context import ToolContext

from tools import memory_tools, memory_store
from tools.nvd_tool import get_cvss_scores_bulk
from tools.manual_tool_calling_llm import ManualToolCallingVllm

MODEL_NAME = "manual-tool-vllm/Qwen/Qwen3.6-27B-FP8"
API_BASE = "http://192.168.175.106:8000/v1"
SERVED_MODEL_NAME = "Qwen/Qwen3.6-27B-FP8"

# Set this to a real NVD API key to make get_cvss_scores_tool ~10x faster.
# Free, instant signup: https://nvd.nist.gov/developers/request-an-api-key

# NVD_API_KEY = None
NVD_API_KEY = "6cf3ff84-731c-4dcc-b636-ac64a790ce2a"


def get_findings_tool(tool_context: ToolContext, severity: str = None, limit: int = 10, offset: int = 0) -> dict:
    """
    Retrieve static-analysis findings to remediate, paginated.

    Args:
        severity: optional filter — "critical", "high", "medium", or "low".
        limit: max findings per call. Keep at 10 or less — larger batches
               have caused 400 errors from exceeding the model's context limit.
        offset: skip this many matching findings (to page through a tier).

    Returns:
        dict with total_matching, returned, has_more, and findings (this
        page only — message/snippet truncated for prompt size).
    """
    return memory_tools.get_findings(tool_context, severity=severity, limit=limit, offset=offset)


def get_cve_context_tool(tool_context: ToolContext) -> dict:
    """
    Retrieve real-world exploit-db context gathered by the CVE-mapping
    agent, keyed by CWE id. May be empty if that agent hasn't run yet —
    that's fine, remediation doesn't depend on it.

    Returns:
        dict mapping CWE id -> exploit-db lookup result.
    """
    return memory_tools.get_cve_context(tool_context)


def get_cvss_scores_tool(tool_context: ToolContext) -> dict:
    """
    Fetch real official CVSS severity scores from NVD for every distinct
    CVE id among the CURRENTLY LOADED findings (call get_findings_tool
    first). Only meaningful for findings with real cve_ids populated —
    that's trivy's dependency-CVE findings, not semgrep/bandit's generic
    CWE-only findings (those have no cve_ids to look up).

    This can be SLOW — NVD rate-limits to a handful of requests per 30s
    without an API key. Only call this if the user actually wants CVSS
    scores, and prefer calling it after filtering findings by severity
    first (fewer distinct CVEs = faster).

    Returns:
        dict mapping each cve_id -> {base_score, base_severity, vector},
        or {"note": ...} if no findings currently loaded have any cve_ids.
    """
    findings = tool_context.state.get("findings", [])
    cve_ids = sorted({cve for f in findings for cve in (f.get("cve_ids") or [])})
    if not cve_ids:
        return {"note": "No CVE ids in the currently loaded findings — nothing to look up. (Likely no trivy findings in this set.)"}

    scores = get_cvss_scores_bulk(cve_ids, api_key=NVD_API_KEY)
    memory_store.write_cvss_scores(scores)
    return scores


root_agent = Agent(
    name="remediation_agent",
    model=ManualToolCallingVllm(
        model=MODEL_NAME,
        api_base=API_BASE,
        served_model_name=SERVED_MODEL_NAME,
    ),
    description="Suggests concrete code fixes for static-analysis findings.",
    instruction=(
        "You are a remediation agent. Call get_findings_tool with "
        "severity='critical' and limit=10 (the default) first. NEVER "
        "increase limit above 10 — larger batches have exceeded the "
        "model's context window and caused request failures. For the "
        "findings returned: (1) file and line, (2) one-sentence risk "
        "explanation, (3) a concrete corrected code suggestion based on "
        "standard secure-coding practice (shell=True -> shell=False with "
        "a list of args, eval() -> ast.literal_eval(), string-formatted "
        "SQL -> parameterized queries, md5 -> sha256, hardcoded secrets "
        "-> environment variables). Findings WITH cve_ids are dependency "
        "findings — each one already represents ALL known CVEs for that "
        "package consolidated together (no duplicate entries per CVE). "
        "For these, state: the package name, how many CVEs affect it, "
        "and the single recommended version to upgrade to (from the "
        "finding's message). After answering, check 'has_more' and 'total_matching' "
        "from the tool result: if has_more is true, tell the user how "
        "many more findings remain in this severity tier and that they "
        "can say 'continue' for the next 10 (call again with the same "
        "severity and offset increased by 10). If has_more is false for "
        "this severity, move to the next tier down (high, then medium, "
        "then low) only if the user asks to continue. You may call "
        "get_cvss_scores_tool if the user asks for CVSS/severity scores "
        "— skip it otherwise since it can be slow. Do not invent "
        "findings that weren't given to you. Exploit-db context "
        "(get_cve_context_tool) is optional severity framing only — "
        "never claim the code matches any specific CVE from that "
        "source, only that it shares the weakness category."
    ),
    tools=[get_findings_tool, get_cve_context_tool, get_cvss_scores_tool],
)