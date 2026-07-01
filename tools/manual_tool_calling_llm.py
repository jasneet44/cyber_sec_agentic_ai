"""
Custom ADK model that talks to a vLLM server WITHOUT using OpenAI-style
structured tool-calling (since the server lacks --enable-auto-tool-choice
and --tool-call-parser, and we don't control it).

Instead, it does exactly what test_manual_tool_calling.py proved works:
  1. Converts ADK's tool declarations into a plain-text system prompt
     instructing the model to emit <tool_call>{"name":..,"arguments":..}</tool_call>
  2. Sends a normal chat-completion request with NO 'tools'/'tool_choice'
     field — so vLLM has nothing to reject.
  3. Parses the model's text reply: if it contains a <tool_call> block,
     converts that into a real ADK FunctionCall part. Otherwise treats the
     reply as the final text answer.
  4. Strips Qwen's <think>...</think> reasoning block before returning
     text to ADK or storing assistant turns — same logic validated in the
     standalone test.

This is what agent.py points root_agent.model at, in place of LiteLlm.
"""

import json
import re
import uuid
from typing import AsyncGenerator, List, Optional

import httpx
from google.adk.models import BaseLlm, LlmRequest, LlmResponse
from google.genai import types

def strip_think(text: str) -> str:
    """Drop everything up to and including the last </think> tag."""
    if "</think>" in text:
        return text.split("</think>")[-1].strip()
    return text.strip()


def extract_tool_call(text: str) -> Optional[dict]:
    """
    Find a tool call after a <tool_call> opening tag and parse the JSON
    object that follows it.

    Deliberately does NOT require a closing </tool_call> tag — the model
    sometimes stops generating right after the JSON object without
    emitting the closing tag, and a regex requiring both tags would
    silently fail and let the raw tag leak through as plain text. Instead
    we locate the opening tag and parse exactly one JSON value
    structurally (matching braces), ignoring whatever comes after it.
    """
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


class ManualToolCallingVllm(BaseLlm):
    """
    ADK model backend for vLLM servers without native tool-calling support.

    Usage in agent.py:
        model=ManualToolCallingVllm(
            model="manual-tool-vllm/Qwen/Qwen3.6-27B-FP8",
            api_base="http://192.168.175.106:8000/v1",
            served_model_name="Qwen/Qwen3.6-27B-FP8",
        )
    """

    model: str = "manual-tool-vllm"
    api_base: str = "http://192.168.175.106:8000/v1"
    served_model_name: str = "Qwen/Qwen3.6-27B-FP8"
    temperature: float = 0.1
    timeout_sec: int = 600
    max_tokens: int = 1200  # hard cap on generation length — without this, a confused model can loop in its own reasoning indefinitely
    max_history_exchanges: int = 6  # keep only the N most recent assistant/user exchange pairs when resending history, to avoid slowly growing past the server's context limit over a long multi-turn session

    @classmethod
    def supported_models(cls) -> List[str]:
        return [r"manual-tool-vllm.*"]

    def _build_tool_instructions(self, llm_request: LlmRequest) -> str:
        """
        Render ADK's tool declarations (from llm_request.config.tools) into
        the same plain-text instruction format validated in
        test_manual_tool_calling.py.
        """
        declarations = []
        tools = getattr(llm_request.config, "tools", None) or []
        for tool in tools:
            for decl in getattr(tool, "function_declarations", None) or []:
                params = {}
                if decl.parameters and decl.parameters.properties:
                    params = list(decl.parameters.properties.keys())
                declarations.append(
                    f"- {decl.name}(target_path: str) - {decl.description or ''} "
                    f"(parameters: {params})"
                )

        if not declarations:
            return ""

        tool_list = "\n".join(declarations)
        return (
            "\n\nYou have access to these tools:\n"
            f"{tool_list}\n\n"
            "When you need to call a tool, respond with EXACTLY this format "
            "and nothing else — no other text before or after it:\n"
            '<tool_call>{"name": "<tool_name>", "arguments": {"<arg>": "<value>"}}</tool_call>\n\n'
            "Only one tool call per response. After a tool result is given "
            "back to you, decide if you need another tool call or can give "
            "a final plain-text answer. Do not use the <tool_call> tag in "
            "your final answer.\n\n"
            "If a user message is unclear, doesn't match any available "
            "tool, or you are unsure what they want, do NOT guess "
            "repeatedly or reason in circles. Simply respond in plain "
            "text asking them to clarify, in one short sentence, and stop."
        )

    def _contents_to_messages(self, llm_request: LlmRequest) -> List[dict]:
        """
        Convert ADK's Content/Part history into plain OpenAI-style chat
        messages, rendering function_call/function_response parts as the
        same text markers used in test_manual_tool_calling.py so the model
        sees a consistent format across the whole conversation.
        """
        messages = []

        system_instruction = ""
        if llm_request.config and llm_request.config.system_instruction:
            si = llm_request.config.system_instruction
            system_instruction = si if isinstance(si, str) else getattr(si, "text", "")

        system_instruction += self._build_tool_instructions(llm_request)
        if system_instruction.strip():
            messages.append({"role": "system", "content": system_instruction})

        for content in llm_request.contents or []:
            role = "assistant" if content.role == "model" else "user"
            text_parts = []
            for part in content.parts or []:
                if part.text:
                    text_parts.append(strip_think(part.text))
                elif part.function_call:
                    text_parts.append(
                        f'<tool_call>{{"name": "{part.function_call.name}", '
                        f'"arguments": {json.dumps(dict(part.function_call.args or {}))}}}</tool_call>'
                    )
                elif part.function_response:
                    text_parts.append(
                        f"TOOL_RESULT: {json.dumps(part.function_response.response)}"
                    )
            if text_parts:
                messages.append({"role": role, "content": "\n".join(text_parts)})

        return self._trim_history(messages)

    def _trim_history(self, messages: List[dict]) -> List[dict]:
        """
        Keep the system message (always) and only the most recent
        max_history_exchanges user/assistant turns. Without this, a long
        multi-turn session (e.g. several rounds of pagination) slowly
        resends more and more history on every call until it exceeds the
        server's context limit — even though each individual exchange was
        already kept small.
        """
        if not messages:
            return messages
        system = [m for m in messages if m["role"] == "system"]
        rest = [m for m in messages if m["role"] != "system"]
        max_messages = self.max_history_exchanges * 2  # user+assistant per exchange
        if len(rest) > max_messages:
            rest = rest[-max_messages:]
        return system + rest

    async def generate_content_async(
        self, llm_request: LlmRequest, stream: bool = False
    ) -> AsyncGenerator[LlmResponse, None]:
        if stream:
            raise NotImplementedError(
                "ManualToolCallingVllm does not support streaming yet — "
                "set stream=False (ADK's default for this flow)."
            )

        messages = self._contents_to_messages(llm_request)

        async with httpx.AsyncClient(timeout=self.timeout_sec) as client:
            resp = await client.post(
                f"{self.api_base}/chat/completions",
                json={
                    "model": self.served_model_name,
                    "messages": messages,
                    "temperature": self.temperature,
                    "max_tokens": self.max_tokens,
                    # Deliberately no 'tools' / 'tool_choice' field — that's
                    # exactly what triggers vLLM's missing-parser 400 error.
                },
            )
            try:
                resp.raise_for_status()
            except httpx.HTTPStatusError as e:
                raise RuntimeError(
                    f"vLLM rejected the request ({resp.status_code}): {resp.text[:1500]}"
                ) from e
            reply = resp.json()["choices"][0]["message"]["content"]

        tool_call = extract_tool_call(reply)

        if tool_call is None:
            final_text = strip_think(reply)
            yield LlmResponse(
                content=types.Content(role="model", parts=[types.Part(text=final_text)])
            )
            return

        function_call = types.FunctionCall(
            id=str(uuid.uuid4()),
            name=tool_call.get("name", ""),
            args=tool_call.get("arguments", {}),
        )
        yield LlmResponse(
            content=types.Content(role="model", parts=[types.Part(function_call=function_call)])
        )