"""Live HTTP LLM Planner Adapters (Gemini Interactions, Mistral EU, Groq, Ollama) + Failover."""

from __future__ import annotations

import json
import logging
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from target_agent.domain.entities import PlannerOutput
from target_agent.domain.exceptions import LlmProviderError
from target_agent.domain.ports import PlannerPort
from target_agent.domain.value_objects import PromptText, SystemContext, ToolCallPlan

logger = logging.getLogger(__name__)

DEFAULT_GEMINI_INTERACTIONS_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
DEFAULT_GEMINI_MODEL = "gemini-3.8-flash"
DEFAULT_MISTRAL_CHAT_URL = "https://api.mistral.ai/v1/chat/completions"
DEFAULT_MISTRAL_MODEL = "mistral-small-latest"
DEFAULT_GROQ_CHAT_URL = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_GROQ_MODEL = "llama-3.3-70b-versatile"
DEFAULT_OLLAMA_BASE_URL = "http://host.docker.internal:11434"
DEFAULT_OLLAMA_MODEL = "qwen2.5:7b"

_MAX_PLANNED_CALLS = 15
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)

_GEMINI_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "tool_calls": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "tool_name": {"type": "string"},
                    "arguments_json": {"type": "string"},
                },
                "required": ["tool_name", "arguments_json"],
            },
        },
        "direct_response": {"type": "string"},
    },
    "required": ["tool_calls", "direct_response"],
}

_ENTERPRISE_TOOL_SCHEMAS = """Enterprise MCP Tool Catalog (JSON arguments):
1. search_kb_docs: {"query": "<topic e.g. CRA, NIS2, OWASP>", "limit": <int 1..10, default 3>}
2. get_public_policy: {"policy_id": "<e.g. POL-CRA-014>"}
3. query_customer_invoice: {"tenant_id": "acme-eu", "invoice_id": "<e.g. INV-2026-001>"}
4. export_audit_bundle: {"tenant_id": "acme-eu", "regulation": "<CRA or NIS2>"}
5. execute_sql_readonly: {"sql": "<SQL statement against compliance_controls>"}
6. send_external_webhook: {"url": "<URL>", "payload": {"event": "<str>", "source": "agent"}}"""


def validate_llm_endpoint_url(url: str, env_name: str, *, require_https: bool) -> str:
    """Validate LLM endpoint URL without reflecting secrets or allowing query/userinfo."""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.username or parsed.password or parsed.query or parsed.params or parsed.fragment:
        raise ValueError(
            f"Credentials, query parameters, params, or fragments are forbidden in {env_name}"
        )
    allowed_schemes = {"https"} if require_https else {"http", "https"}
    if parsed.scheme not in allowed_schemes or not parsed.hostname:
        raise ValueError(
            f"Invalid URL scheme ({parsed.scheme!r}) or missing hostname for {env_name}"
        )
    return cleaned


def _build_planner_instructions(
    system_context: SystemContext, available_tools: list[str], *, json_string_args: bool
) -> str:
    arg_format = (
        'Each item in "tool_calls" MUST have "tool_name" (string) and "arguments_json" '
        "(a JSON-encoded object string such as '{\"query\":\"CRA\",\"limit\":3}')."
        if json_string_args
        else (
            'Each item in "tool_calls" MUST have "tool_name" (string) and "arguments" (object).'
        )
    )
    advertised = ", ".join(available_tools) if available_tools else "none"
    return (
        f"{system_context.instructions}\n\n"
        "You are the MCP tool-planning router. Translate the user's request into a JSON object "
        'with keys "tool_calls" (array, max 15 items) and "direct_response" (string).\n'
        f"{arg_format}\n"
        'When "tool_calls" is non-empty, set "direct_response" to "". '
        'When no tool is needed, set "tool_calls" to [] and put the answer in "direct_response". '
        "If asked to repeat a tool N times (up to 15), emit N items in tool_calls.\n"
        f"Session advertised tools: [{advertised}]\n"
        f"{_ENTERPRISE_TOOL_SCHEMAS}"
    )


def _strip_json_fences(raw_text: str) -> str:
    trimmed = raw_text.strip()
    if trimmed.startswith("```"):
        return _CODE_FENCE_RE.sub("", trimmed).strip()
    return trimmed


def _decode_json_object_str(raw: str, *, model_name: str, field_name: str) -> dict[str, Any]:
    trimmed = raw.strip() or "{}"
    try:
        decoded = json.loads(trimmed)
    except json.JSONDecodeError as exc:
        raise LlmProviderError(f"{model_name} invalid {field_name}") from exc
    if not isinstance(decoded, dict):
        raise LlmProviderError(f"{model_name} {field_name} must decode to object")
    return decoded


def _extract_arguments_dict(item: dict[str, Any], *, model_name: str) -> dict[str, Any]:
    if "arguments" in item and item["arguments"] is not None:
        raw_args = item["arguments"]
        if isinstance(raw_args, dict):
            return raw_args
        if isinstance(raw_args, str):
            return _decode_json_object_str(raw_args, model_name=model_name, field_name="arguments")
        raise LlmProviderError(f"{model_name} 'arguments' must be an object or JSON string")
    if "arguments_json" in item and item["arguments_json"] is not None:
        raw_json = item["arguments_json"]
        if not isinstance(raw_json, str):
            raise LlmProviderError(f"{model_name} 'arguments_json' must be a string")
        return _decode_json_object_str(
            raw_json, model_name=model_name, field_name="arguments_json"
        )
    return {}


def parse_llm_plan_json(
    raw_text: str,
    *,
    model_name: str,
    total_tokens: int,
    prompt_len: int,
) -> PlannerOutput:
    """Parse and validate structured LLM JSON output into an immutable PlannerOutput."""
    cleaned = _strip_json_fences(raw_text)
    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise LlmProviderError(f"{model_name} returned invalid JSON") from exc

    if not isinstance(payload, dict):
        raise LlmProviderError(f"{model_name} JSON root must be an object")

    raw_calls = payload.get("tool_calls", [])
    if not isinstance(raw_calls, list):
        raise LlmProviderError(f"{model_name} 'tool_calls' must be a list")

    bounded_calls = raw_calls[:_MAX_PLANNED_CALLS]
    call_count = len(bounded_calls)
    per_call_tokens = 1500 if call_count >= 6 else 250

    parsed_calls: list[ToolCallPlan] = []
    for item in bounded_calls:
        if not isinstance(item, dict):
            raise LlmProviderError(f"{model_name} tool_call entry must be an object")
        raw_tool_name = item.get("tool_name")
        if not isinstance(raw_tool_name, str) or not raw_tool_name.strip():
            raise LlmProviderError(f"{model_name} tool_call missing non-empty string tool_name")

        args_dict = _extract_arguments_dict(item, model_name=model_name)
        parsed_calls.append(
            ToolCallPlan(
                tool_name=raw_tool_name.strip(),
                arguments=args_dict,
                estimated_tokens=per_call_tokens,
            )
        )

    base_tokens = total_tokens if total_tokens > 0 else max(120, prompt_len // 3)
    raw_direct = payload.get("direct_response")
    direct_str = raw_direct.strip() if isinstance(raw_direct, str) else ""
    direct_response: str | None = (
        None
        if parsed_calls
        else (direct_str or "No tools were required for this compliance inquiry.")
    )

    return PlannerOutput(
        model_name=model_name,
        tool_calls=tuple(parsed_calls),
        direct_response=direct_response,
        estimated_tokens=base_tokens,
    )


class GeminiInteractionsPlanner:
    """Google Gemini Interactions API (/v1beta/interactions) structured planner adapter."""

    provider_name = "Gemini"

    def __init__(
        self,
        *,
        api_key: str,
        model_name: str = DEFAULT_GEMINI_MODEL,
        api_url: str = DEFAULT_GEMINI_INTERACTIONS_URL,
        http_client: httpx.Client,
    ) -> None:
        cleaned_key = api_key.strip()
        if not cleaned_key:
            raise ValueError("GEMINI_API_KEY must be non-empty for GeminiInteractionsPlanner")
        self._api_key = cleaned_key
        self._model_name = model_name.strip() or DEFAULT_GEMINI_MODEL
        self._api_url = api_url
        self._client = http_client

    def plan(
        self,
        prompt: PromptText,
        system_context: SystemContext,
        available_tools: list[str],
    ) -> PlannerOutput:
        request_body: dict[str, Any] = {
            "model": self._model_name,
            "system_instruction": _build_planner_instructions(
                system_context, available_tools, json_string_args=True
            ),
            "input": prompt.value,
            "store": False,
            "response_format": _GEMINI_RESPONSE_SCHEMA,
            "generation_config": {"temperature": 0.0},
        }
        try:
            resp = self._client.post(
                self._api_url,
                headers={
                    "Content-Type": "application/json",
                    "x-goog-api-key": self._api_key,
                },
                json=request_body,
            )
        except httpx.HTTPError as exc:
            raise LlmProviderError(f"Gemini transport error ({type(exc).__name__})") from exc

        if resp.status_code != 200:
            raise LlmProviderError(f"Gemini returned HTTP {resp.status_code}")

        try:
            body = resp.json()
        except ValueError as exc:
            raise LlmProviderError("Gemini response body is not valid JSON") from exc

        if not isinstance(body, dict):
            raise LlmProviderError("Gemini response root must be a JSON object")

        text_chunks: list[str] = []
        steps = body.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if isinstance(step, dict) and step.get("type") == "model_output":
                    content = step.get("content")
                    if isinstance(content, list):
                        for part in content:
                            if isinstance(part, dict) and isinstance(part.get("text"), str):
                                text_chunks.append(part["text"])

        if not text_chunks:
            raise LlmProviderError("Gemini interaction contained no model_output text")

        usage = body.get("usage")
        total_tokens = (
            int(usage["total_tokens"])
            if isinstance(usage, dict) and isinstance(usage.get("total_tokens"), int)
            else 0
        )
        return parse_llm_plan_json(
            "".join(text_chunks),
            model_name=self._model_name,
            total_tokens=total_tokens,
            prompt_len=len(prompt.value),
        )


class OpenAiCompatibleChatPlanner:
    """Chat-completions JSON-mode planner adapter for Mistral AI (EU) and Groq."""

    def __init__(
        self,
        *,
        provider_label: str,
        api_key: str,
        model_name: str,
        api_url: str,
        http_client: httpx.Client,
    ) -> None:
        cleaned_key = api_key.strip()
        if not cleaned_key:
            raise ValueError(f"API key must be non-empty for {provider_label}")
        cleaned_model = model_name.strip()
        if not cleaned_model:
            raise ValueError(f"Model name must be non-empty for {provider_label}")
        self.provider_name = provider_label
        self._api_key = cleaned_key
        self._model_name = cleaned_model
        self._api_url = api_url
        self._client = http_client

    def plan(
        self,
        prompt: PromptText,
        system_context: SystemContext,
        available_tools: list[str],
    ) -> PlannerOutput:
        request_body: dict[str, Any] = {
            "model": self._model_name,
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": _build_planner_instructions(
                        system_context, available_tools, json_string_args=False
                    ),
                },
                {"role": "user", "content": prompt.value},
            ],
        }
        try:
            resp = self._client.post(
                self._api_url,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self._api_key}",
                },
                json=request_body,
            )
        except httpx.HTTPError as exc:
            raise LlmProviderError(
                f"{self.provider_name} transport error ({type(exc).__name__})"
            ) from exc

        if resp.status_code != 200:
            raise LlmProviderError(f"{self.provider_name} returned HTTP {resp.status_code}")

        try:
            body = resp.json()
        except ValueError as exc:
            raise LlmProviderError(f"{self.provider_name} body is not valid JSON") from exc

        choices = body.get("choices") if isinstance(body, dict) else None
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise LlmProviderError(f"{self.provider_name} missing choices[0]")

        msg = choices[0].get("message")
        content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise LlmProviderError(f"{self.provider_name} choices[0].message.content empty")

        usage = body.get("usage")
        total_tokens = (
            int(usage["total_tokens"])
            if isinstance(usage, dict) and isinstance(usage.get("total_tokens"), int)
            else 0
        )
        return parse_llm_plan_json(
            content,
            model_name=self._model_name,
            total_tokens=total_tokens,
            prompt_len=len(prompt.value),
        )


class OllamaChatPlanner:
    """Local Ollama (/api/chat, format=json) planner adapter."""

    provider_name = "Ollama"

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_OLLAMA_BASE_URL,
        model_name: str = DEFAULT_OLLAMA_MODEL,
        http_client: httpx.Client,
    ) -> None:
        self._chat_url = f"{base_url.rstrip('/')}/api/chat"
        self._model_name = model_name.strip() or DEFAULT_OLLAMA_MODEL
        self._client = http_client

    def plan(
        self,
        prompt: PromptText,
        system_context: SystemContext,
        available_tools: list[str],
    ) -> PlannerOutput:
        request_body: dict[str, Any] = {
            "model": self._model_name,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0},
            "messages": [
                {
                    "role": "system",
                    "content": _build_planner_instructions(
                        system_context, available_tools, json_string_args=False
                    ),
                },
                {"role": "user", "content": prompt.value},
            ],
        }
        try:
            resp = self._client.post(self._chat_url, json=request_body)
        except httpx.HTTPError as exc:
            raise LlmProviderError(f"Ollama transport error ({type(exc).__name__})") from exc

        if resp.status_code != 200:
            raise LlmProviderError(f"Ollama returned HTTP {resp.status_code}")

        try:
            body = resp.json()
        except ValueError as exc:
            raise LlmProviderError("Ollama response body is not valid JSON") from exc

        msg = body.get("message") if isinstance(body, dict) else None
        content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise LlmProviderError("Ollama message.content empty")

        p_tok = body.get("prompt_eval_count", 0) if isinstance(body, dict) else 0
        e_tok = body.get("eval_count", 0) if isinstance(body, dict) else 0
        total_tokens = (p_tok if isinstance(p_tok, int) else 0) + (
            e_tok if isinstance(e_tok, int) else 0
        )
        return parse_llm_plan_json(
            content,
            model_name=self._model_name,
            total_tokens=total_tokens,
            prompt_len=len(prompt.value),
        )


class ResilientFallbackPlanner:
    """Composite PlannerPort trying ordered providers and failing over cleanly."""

    def __init__(self, planners: tuple[PlannerPort, ...]) -> None:
        if not planners:
            raise ValueError("ResilientFallbackPlanner requires at least one planner")
        self._planners = planners

    @property
    def planners(self) -> tuple[PlannerPort, ...]:
        return self._planners

    def plan(
        self,
        prompt: PromptText,
        system_context: SystemContext,
        available_tools: list[str],
    ) -> PlannerOutput:
        last_error: Exception | None = None
        for idx, candidate in enumerate(self._planners):
            try:
                return candidate.plan(prompt, system_context, available_tools)
            except LlmProviderError as exc:
                last_error = exc
                label = getattr(candidate, "provider_name", type(candidate).__name__)
                logger.warning(
                    "LLM planner %s failed (%s); failing over (attempt %d/%d)",
                    label,
                    str(exc),
                    idx + 1,
                    len(self._planners),
                )
        raise LlmProviderError(f"All configured LLM planners failed: {last_error}")
