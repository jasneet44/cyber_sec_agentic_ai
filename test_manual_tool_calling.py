"""
Standalone proof-of-concept for manual tool-calling against the vLLM server.

This talks to vLLM's /v1/chat/completions endpoint directly via plain HTTP —
no ADK, no LiteLLM. The point is to prove that:
  1. We can ask Qwen to emit a structured tool call as plain text (since the
     server can't do real structured tool-calling without
     --enable-auto-tool-choice / --tool-call-parser), and
  2. We can reliably parse that text back into a real function call.

If this works, agent.py gets a thin ADK BaseLlm wrapper around the same logic.
If it doesn't, we know the actual server/model behavior before touching ADK.

Usage:
    python -m test_manual_tool_calling "Scan test_samples/vulnerable_sample.py"
"""

import json
import re
import sys

import httpx

from tools import run_semgrep, run_bandit

API_BASE = "http://192.168.175.106:8000/v1"
MODEL_NAME = "Qwen/Qwen3.6-27B-FP8"
MAX_TOOL_ROUNDS = 5

# Maps the names the model is told about to the real Python functions.
AVAILABLE_TOOLS = {
    "scan_with_semgrep": run_semgrep,
    "scan_with_bandit": run_bandit,
}

SYSTEM_PROMPT = """You are a Python security static-analysis assistant.

You have access to these tools:

1. scan_with_semgrep(target_path: str) - Runs semgrep static analysis on a
   Python file or directory. Use for general security pattern issues.
2. scan_with_bandit(target_path: str) - Runs bandit static analysis on a
   Python file or directory. Use for Python-specific security issues.

When you need to call a tool, respond with EXACTLY this format and nothing
else — no other text before or after it:
<tool_call>{"name": "scan_with_semgrep", "arguments": {"target_path": "some/path"}}</tool_call>

Only one tool call per response. After a tool result is given back to you
(in a message starting with TOOL_RESULT:), decide if you need to call
another tool or if you can now give the user a final plain-text answer.
When giving a final answer, do not use the <tool_call> tag at all — just
respond in normal prose summarizing what was found.
"""

TOOL_CALL_PATTERN = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)


def strip_think(text: str) -> str:
    """
    Qwen3-style models emit a <think>...</think> reasoning block before the
    actual reply. We always want the clean text after the LAST </think> —
    both for what we show the user, and for what we feed back into history
    (replaying raw reasoning tokens into future prompts wastes context and
    isn't meant to be reused).
    """
    if "</think>" in text:
        return text.split("</think>")[-1].strip()
    return text.strip()


def extract_tool_call(text: str):
    """Same robust parsing as manual_tool_calling_llm.py — no closing tag required."""
    idx = text.find("<tool_call>")
    if idx == -1:
        return None
    json_start = idx + len("<tool_call>")
    while json_start < len(text) and text[json_start].isspace():
        json_start += 1
    try:
        obj, _ = json.JSONDecoder().raw_decode(text, json_start)
        return obj
    except (json.JSONDecodeError, ValueError):
        return None


def call_vllm(messages: list) -> str:
    """
    Plain chat-completion call. Deliberately NOT sending a 'tools' field —
    that's what triggers vLLM's tool_choice='auto' gate and the 400 error.
    """
    resp = httpx.post(
        f"{API_BASE}/chat/completions",
        json={
            "model": MODEL_NAME,
            "messages": messages,
            "temperature": 0.1,
        },
        timeout=120,
    )
    resp.raise_for_status()
    return resp.json()["choices"][0]["message"]["content"]


def summarize_for_model(findings: list) -> dict:
    by_severity = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
    return {"total_findings": len(findings), "by_severity": by_severity}


def run_tool(name: str, arguments: dict) -> dict:
    fn = AVAILABLE_TOOLS.get(name)
    if fn is None:
        return {"error": f"unknown tool '{name}'"}
    try:
        findings = fn(**arguments)
    except RuntimeError as e:
        return {"error": str(e)}
    return summarize_for_model(findings)


def main():
    user_query = sys.argv[1] if len(sys.argv) > 1 else "Scan test_samples/vulnerable_sample.py"

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_query},
    ]

    for round_num in range(1, MAX_TOOL_ROUNDS + 1):
        print(f"\n--- round {round_num}: calling vLLM ---")
        reply = call_vllm(messages)
        print(f"raw model reply:\n{reply}\n")

        tool_call = extract_tool_call(reply)
        if tool_call is None:
            print("=== FINAL ANSWER ===")
            print(strip_think(reply))
            return

        name = tool_call.get("name")
        arguments = tool_call.get("arguments", {})
        print(f"parsed tool call: {name}({arguments})")

        result = run_tool(name, arguments)
        print(f"tool result: {result}")

        # Feed the model's own tool-call text back as its turn, then the
        # result as a new user turn, so it has full context for the next round.
        # We strip the <think> block before storing — only the tool_call
        # tag itself is relevant context for future rounds, the reasoning
        # that produced it isn't meant to be replayed.
        messages.append({"role": "assistant", "content": strip_think(reply)})
        messages.append({"role": "user", "content": f"TOOL_RESULT: {json.dumps(result)}"})

    print("Hit MAX_TOOL_ROUNDS without a final answer — something's looping.")


if __name__ == "__main__":
    main()