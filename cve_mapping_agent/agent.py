"""
CVE-mapping agent. Reads findings already in memory (written by
python_static_analysis_agent), and for each distinct CWE among them,
looks up real-world exploit-db examples sharing that weakness category.

Honesty note (see tools/exploitdb_tool.py for the full explanation): this
is illustrative real-world context, NOT a claim that the scanned code
matches any specific CVE. The agent's instruction below enforces that the
disclaimer is always included in its summary.

Run from the project root:
    adk run cve_mapping_agent
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from google.adk.agents import Agent
from google.adk.tools.tool_context import ToolContext

from tools import memory_store
from tools.exploitdb_tool import lookup_cwe_examples
from tools.manual_tool_calling_llm import ManualToolCallingVllm

MODEL_NAME = "manual-tool-vllm/Qwen/Qwen3.6-27B-FP8"
API_BASE = "http://192.168.175.106:8000/v1"
SERVED_MODEL_NAME = "Qwen/Qwen3.6-27B-FP8"


def map_findings_to_exploit_context(tool_context: ToolContext) -> dict:
    """
    Map every distinct CWE among current findings to real-world exploit-db
    examples, in one call. Enumerating distinct CWEs from potentially
    hundreds of findings is a mechanical set operation — done here in
    plain Python rather than asking the model to read a giant findings
    dump and manually pick out unique CWEs (slow, token-heavy, and what
    caused this agent to time out / cut off mid-response on large finding
    sets previously).

    Returns:
        dict with cwes_mapped (list), examples_count per CWE, and the
        disclaimer that MUST be included verbatim when reporting this.
    """
    findings = memory_store.read_findings()
    distinct_cwes = sorted({cwe for f in findings for cwe in (f.get("cwe") or [])})

    examples_count = {}
    for cwe in distinct_cwes:
        result = lookup_cwe_examples(cwe)
        memory_store.write_cve_context(cwe, result)
        examples_count[cwe] = len(result.get("examples", []))

    return {
        "total_findings_scanned": len(findings),
        "cwes_mapped": distinct_cwes,
        "examples_count": examples_count,
        "disclaimer": (
            "These are real-world examples of the same weakness category, "
            "not evidence that this specific code matches any listed CVE."
        ),
    }


root_agent = Agent(
    name="cve_mapping_agent",
    model=ManualToolCallingVllm(
        model=MODEL_NAME,
        api_base=API_BASE,
        served_model_name=SERVED_MODEL_NAME,
    ),
    description="Maps static-analysis findings' CWE categories to real-world exploit-db examples.",
    instruction=(
        "Call map_findings_to_exploit_context exactly once — it handles "
        "everything internally (reading findings, finding distinct CWEs, "
        "looking up examples for each). Do not call it more than once. "
        "After it returns, summarize per CWE: how many real-world "
        "exploit-db examples were found. You MUST end your summary with "
        "this exact disclaimer, unmodified: 'These are real-world "
        "examples of the same weakness category, not evidence that this "
        "specific code matches any listed CVE.' Do not claim the scanned "
        "code IS any of these CVEs."
    ),
    tools=[map_findings_to_exploit_context],
)