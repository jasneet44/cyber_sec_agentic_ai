"""
Read-only ADK tools for retrieving what's already in memory (the
file-backed store in memory_store.py). Used by the CVE-mapping agent and
the remediation agent — neither of them runs scans themselves, they just
read what the static-analysis agent already found.
"""

from typing import Optional

from google.adk.tools.tool_context import ToolContext

from . import memory_store

# Trivy's CVE descriptions especially can run several paragraphs long.
# The LLM doesn't need the full text to summarize or remediate — a
# truncated version keeps prompt size bounded regardless of repo size.
# Full untruncated findings always remain in memory_store on disk.
MESSAGE_TRUNCATE_LEN = 150
SNIPPET_TRUNCATE_LEN = 150
DEFAULT_LIMIT = 10  # hard cap per call — 54 "high" findings alone hit a 32768-token context limit even truncated


def _trim_for_llm(findings: list) -> list:
    trimmed = []
    for f in findings:
        f = dict(f)
        # Drop fields the LLM doesn't need to write a fix (saves tokens
        # without losing anything actionable). Full record stays on disk.
        f.pop("title", None)
        f.pop("confidence", None)
        msg = f.get("message", "")
        if len(msg) > MESSAGE_TRUNCATE_LEN:
            f["message"] = msg[:MESSAGE_TRUNCATE_LEN].rstrip() + "..."
        snippet = f.get("snippet", "")
        if len(snippet) > SNIPPET_TRUNCATE_LEN:
            f["snippet"] = snippet[:SNIPPET_TRUNCATE_LEN].rstrip() + "..."
        trimmed.append(f)
    return trimmed


def get_findings(
    tool_context: ToolContext,
    severity: Optional[str] = None,
    limit: int = DEFAULT_LIMIT,
    offset: int = 0,
) -> dict:
    """
    Retrieve previously-discovered static-analysis findings from memory,
    paginated.

    Args:
        severity: optional filter — "low", "medium", "high", or "critical".
        limit: max findings to return in this call. DEFAULTS TO 10 and
               should generally stay small — a single call with 50+ full
               findings has been observed to exceed the model's 32768
               token context limit on its own. Page through with offset
               instead of raising this.
        offset: how many matching findings to skip (for paging through a
                tier larger than `limit`).

    Returns:
        dict with "total_matching" (how many findings match the severity
        filter overall, NOT just this page), "returned" (count in this
        page), "has_more" (bool), and "findings" (this page only, message/
        snippet truncated for prompt size — full text stays on disk).
    """
    findings = memory_store.read_findings()
    if severity:
        findings = [f for f in findings if f["severity"] == severity.lower()]
    total_matching = len(findings)
    page = findings[offset:offset + limit]
    tool_context.state["findings"] = page  # mirror this page into session state
    return {
        "total_matching": total_matching,
        "returned": len(page),
        "has_more": offset + limit < total_matching,
        "findings": _trim_for_llm(page),
    }


def get_cve_context(tool_context: ToolContext) -> dict:
    """
    Retrieve previously-gathered exploit-db context, keyed by CWE id.
    Populated by the CVE-mapping agent's map_cwe_to_exploits tool.

    Returns:
        dict mapping each CWE id to its lookup_cwe_examples() result.
        Empty dict if the CVE-mapping agent hasn't run yet.
    """
    context = memory_store.read_cve_context()
    tool_context.state["cve_context"] = context
    return context