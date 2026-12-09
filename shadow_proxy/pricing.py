"""Pricing catalog, token estimation, and cost calculation for LLM and Cloud APIs."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ModelPricing:
    """Per-1M-token USD pricing and tier classification for an LLM model."""

    provider: str
    model: str
    input_per_1m: float
    output_per_1m: float
    cached_input_per_1m: float
    tier: str  # "flagship", "reasoning", "mini", "standard"
    recommended_downgrade: str | None = None


@dataclass(frozen=True)
class CloudApiPricing:
    """Per-request and per-KB USD pricing for non-LLM third-party Cloud/SaaS APIs."""

    provider: str
    endpoint_pattern: str
    per_call_usd: float
    per_kb_usd: float = 0.0
    description: str = ""


# Built-in reference pricing (USD per 1M tokens) — easily extensible via config
LLM_PRICING_TABLE: dict[str, ModelPricing] = {
    # OpenAI
    "gpt-4o": ModelPricing("openai", "gpt-4o", 2.50, 10.00, 1.25, "flagship", "gpt-4o-mini"),
    "gpt-4o-mini": ModelPricing("openai", "gpt-4o-mini", 0.15, 0.60, 0.075, "mini"),
    "gpt-4.1": ModelPricing("openai", "gpt-4.1", 2.00, 8.00, 0.50, "flagship", "gpt-4.1-mini"),
    "gpt-4.1-mini": ModelPricing("openai", "gpt-4.1-mini", 0.40, 1.60, 0.10, "mini"),
    "gpt-4.1-nano": ModelPricing("openai", "gpt-4.1-nano", 0.10, 0.40, 0.025, "mini"),
    "gpt-4-turbo": ModelPricing("openai", "gpt-4-turbo", 10.00, 30.00, 5.00, "flagship", "gpt-4o-mini"),
    "o1": ModelPricing("openai", "o1", 15.00, 60.00, 7.50, "reasoning", "o3-mini"),
    "o3": ModelPricing("openai", "o3", 2.00, 8.00, 0.50, "reasoning", "o4-mini"),
    "o3-mini": ModelPricing("openai", "o3-mini", 1.10, 4.40, 0.55, "mini"),
    "o4-mini": ModelPricing("openai", "o4-mini", 1.10, 4.40, 0.275, "mini"),
    "text-embedding-3-large": ModelPricing("openai", "text-embedding-3-large", 0.13, 0.0, 0.13, "standard", "text-embedding-3-small"),
    "text-embedding-3-small": ModelPricing("openai", "text-embedding-3-small", 0.02, 0.0, 0.02, "mini"),
    # Anthropic
    "claude-opus-4": ModelPricing("anthropic", "claude-opus-4", 15.00, 75.00, 1.50, "flagship", "claude-3-5-haiku"),
    "claude-sonnet-4": ModelPricing("anthropic", "claude-sonnet-4", 3.00, 15.00, 0.30, "flagship", "claude-3-5-haiku"),
    "claude-3-7-sonnet": ModelPricing("anthropic", "claude-3-7-sonnet", 3.00, 15.00, 0.30, "flagship", "claude-3-5-haiku"),
    "claude-3-5-sonnet": ModelPricing("anthropic", "claude-3-5-sonnet", 3.00, 15.00, 0.30, "flagship", "claude-3-5-haiku"),
    "claude-3-5-haiku": ModelPricing("anthropic", "claude-3-5-haiku", 0.80, 4.00, 0.08, "mini"),
    # Google Gemini
    "gemini-2.5-pro": ModelPricing("gemini", "gemini-2.5-pro", 1.25, 10.00, 0.3125, "flagship", "gemini-2.5-flash"),
    "gemini-2.5-flash": ModelPricing("gemini", "gemini-2.5-flash", 0.30, 2.50, 0.075, "mini"),
    "gemini-2.5-flash-lite": ModelPricing("gemini", "gemini-2.5-flash-lite", 0.10, 0.40, 0.025, "mini"),
    "gemini-1.5-pro": ModelPricing("gemini", "gemini-1.5-pro", 1.25, 5.00, 0.3125, "flagship", "gemini-2.5-flash"),
}

CLOUD_API_PRICING: list[CloudApiPricing] = [
    CloudApiPricing("maps", "/maps/api/place", 0.032, 0.0, "Google Maps Places API"),
    CloudApiPricing("maps", "/maps/api/directions", 0.010, 0.0, "Google Maps Directions API"),
    CloudApiPricing("maps", "/maps/api/geocode", 0.005, 0.0, "Google Maps Geocoding API"),
    CloudApiPricing("maps", "", 0.007, 0.0, "Google Maps API (default)"),
    CloudApiPricing("twilio", "/Messages", 0.0079, 0.0, "Twilio Programmable SMS"),
    CloudApiPricing("twilio", "/Calls", 0.014, 0.0, "Twilio Voice Call"),
    CloudApiPricing("twilio", "", 0.008, 0.0, "Twilio API (default)"),
    CloudApiPricing("serper", "/search", 0.001, 0.0, "Serper Search API"),
    CloudApiPricing("serper", "", 0.001, 0.0, "Serper API"),
    CloudApiPricing("stripe", "/v1/radar", 0.050, 0.0, "Stripe Radar Fraud Check"),
    CloudApiPricing("stripe", "/v1/identity", 1.500, 0.0, "Stripe Identity Verification"),
    CloudApiPricing("stripe", "", 0.0005, 0.0, "Stripe Metered API Call"),
]

_WORD_SPLIT_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)


def estimate_tokens_from_text(text: str) -> int:
    """Estimate BPE-style token count from text without requiring external tokenizers.

    Combines character-length heuristics (~3.8 chars/token for mixed prose/code/JSON)
    with lexical punctuation/identifier splitting so dense JSON schemas are not
    under-counted.
    """
    if not text:
        return 0
    char_est = math.ceil(len(text) / 3.8)
    piece_est = math.ceil(len(_WORD_SPLIT_RE.findall(text)) * 1.15)
    return max(1, int(round((char_est + piece_est) / 2.0)))


def lookup_model_pricing(provider: str, model: str | None) -> ModelPricing:
    """Resolve model pricing using exact, prefix, or provider fallback matching."""
    if model:
        normalized = model.strip().lower()
        # Strip provider prefix such as "models/gemini-2.5-pro"
        if "/" in normalized:
            normalized = normalized.split("/")[-1]
        if normalized in LLM_PRICING_TABLE:
            return LLM_PRICING_TABLE[normalized]
        # Prefix match handles dated snapshots like gpt-4o-2024-11-20 or claude-3-7-sonnet-20250219
        for key in sorted(LLM_PRICING_TABLE.keys(), key=len, reverse=True):
            if normalized.startswith(key):
                return LLM_PRICING_TABLE[key]

    provider_l = (provider or "").lower()
    if provider_l == "anthropic":
        return LLM_PRICING_TABLE["claude-3-7-sonnet"]
    if provider_l == "gemini":
        return LLM_PRICING_TABLE["gemini-2.5-flash"]
    if provider_l == "openai":
        return LLM_PRICING_TABLE["gpt-4o"]
    return ModelPricing(provider_l or "custom", model or "unknown", 1.50, 6.00, 0.50, "standard")


def lookup_cloud_pricing(provider: str, path: str) -> CloudApiPricing:
    """Resolve per-call / per-KB pricing for non-LLM cloud APIs."""
    provider_l = (provider or "").lower()
    path_l = (path or "").lower()
    for rule in CLOUD_API_PRICING:
        if rule.provider == provider_l and rule.endpoint_pattern.lower() in path_l:
            return rule
    return CloudApiPricing(provider_l or "cloud", "", 0.002, 0.0001, "Generic Third-Party Cloud API")


def _extract_text_from_content(content: Any) -> str:
    """Flatten string, OpenAI content-part lists, or Gemini parts into text."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        chunks: list[str] = []
        for item in content:
            if isinstance(item, str):
                chunks.append(item)
            elif isinstance(item, dict):
                if "text" in item and isinstance(item["text"], str):
                    chunks.append(item["text"])
                elif item.get("type") == "image_url":
                    chunks.append("[image_url_85_tokens]" * 15)
                elif "inlineData" in item:
                    chunks.append("[inline_media]" * 30)
                else:
                    chunks.append(str(item))
        return "\n".join(chunks)
    if isinstance(content, dict):
        if "text" in content and isinstance(content["text"], str):
            return content["text"]
        return str(content)
    return str(content)


def analyze_llm_request_tokens(
    provider: str, path: str, body: dict[str, Any] | None
) -> dict[str, Any]:
    """Break down LLM request tokens into system, history, user, and tools components."""
    if not isinstance(body, dict):
        return {
            "is_llm": False,
            "model": None,
            "system_tokens": 0,
            "history_tokens": 0,
            "user_tokens": 0,
            "tools_tokens": 0,
            "total_input_tokens": 0,
            "turn_count": 0,
            "max_output_tokens": None,
            "has_cache_hint": False,
            "stream": False,
            "prompt_preview": "",
            "system_signature": "",
        }

    model = body.get("model")
    if not model and "models/" in path:
        # Gemini style: /v1beta/models/gemini-2.5-pro:generateContent
        segment = path.split("models/", 1)[-1].split(":", 1)[0].split("/", 1)[0]
        model = segment or None

    is_llm = bool(
        model
        or "messages" in body
        or "contents" in body
        or "prompt" in body
        or "input" in body
        or provider in {"openai", "anthropic", "gemini"}
    )
    if not is_llm:
        return {
            "is_llm": False,
            "model": None,
            "system_tokens": 0,
            "history_tokens": 0,
            "user_tokens": 0,
            "tools_tokens": 0,
            "total_input_tokens": 0,
            "turn_count": 0,
            "max_output_tokens": None,
            "has_cache_hint": False,
            "stream": False,
            "prompt_preview": "",
            "system_signature": "",
        }

    system_texts: list[str] = []
    history_texts: list[str] = []
    user_texts: list[str] = []
    has_cache_hint = False

    # Anthropic top-level system or Gemini systemInstruction
    if "system" in body:
        sys_val = body["system"]
        if isinstance(sys_val, list):
            for block in sys_val:
                if isinstance(block, dict) and block.get("cache_control"):
                    has_cache_hint = True
        system_texts.append(_extract_text_from_content(sys_val))
    if "systemInstruction" in body:
        system_texts.append(_extract_text_from_content(body["systemInstruction"]))
    if "cachedContent" in body:
        has_cache_hint = True

    messages = body.get("messages")
    turn_count = 0
    if isinstance(messages, list):
        turn_count = len(messages)
        non_system_indices = [
            idx
            for idx, msg in enumerate(messages)
            if isinstance(msg, dict) and msg.get("role") != "system"
        ]
        last_non_system = non_system_indices[-1] if non_system_indices else -1
        for idx, msg in enumerate(messages):
            if not isinstance(msg, dict):
                continue
            role = msg.get("role", "user")
            content_raw = msg.get("content", "")
            if isinstance(content_raw, list):
                for part in content_raw:
                    if isinstance(part, dict) and part.get("cache_control"):
                        has_cache_hint = True
            text = _extract_text_from_content(content_raw)
            if role in {"system", "developer"}:
                system_texts.append(text)
            elif idx == last_non_system:
                user_texts.append(text)
            else:
                history_texts.append(text)
    elif isinstance(body.get("contents"), list):
        # Gemini generateContent payload
        contents = body["contents"]
        turn_count = len(contents)
        for idx, item in enumerate(contents):
            if not isinstance(item, dict):
                continue
            parts_text = _extract_text_from_content(item.get("parts", item))
            if idx == len(contents) - 1:
                user_texts.append(parts_text)
            else:
                history_texts.append(parts_text)
    else:
        for key in ("prompt", "input"):
            if key in body:
                user_texts.append(_extract_text_from_content(body[key]))
                turn_count = 1

    tools_raw = body.get("tools") or body.get("functions") or []
    tools_tokens = estimate_tokens_from_text(str(tools_raw)) if tools_raw else 0

    system_joined = "\n".join(t for t in system_texts if t)
    history_joined = "\n".join(t for t in history_texts if t)
    user_joined = "\n".join(t for t in user_texts if t)

    system_tokens = estimate_tokens_from_text(system_joined)
    history_tokens = estimate_tokens_from_text(history_joined)
    user_tokens = estimate_tokens_from_text(user_joined)
    # Add ~4 tokens per message framing overhead
    framing_tokens = turn_count * 4
    total_input_tokens = system_tokens + history_tokens + user_tokens + tools_tokens + framing_tokens

    max_output_tokens = (
        body.get("max_completion_tokens")
        or body.get("max_tokens")
        or (body.get("generationConfig") or {}).get("maxOutputTokens")
    )
    if max_output_tokens is not None:
        try:
            max_output_tokens = int(max_output_tokens)
        except (TypeError, ValueError):
            max_output_tokens = None

    preview_parts = []
    if system_joined:
        preview_parts.append(f"[system] {system_joined[:400]}")
    if history_joined:
        preview_parts.append(f"[history x{max(0, turn_count - 1)}] {history_joined[:350]}")
    if user_joined:
        preview_parts.append(f"[user] {user_joined[:500]}")
    if tools_tokens > 0:
        preview_parts.append(f"[tools ~{tools_tokens} tok]")

    return {
        "is_llm": True,
        "model": model or lookup_model_pricing(provider, None).model,
        "system_tokens": system_tokens,
        "history_tokens": history_tokens,
        "user_tokens": user_tokens,
        "tools_tokens": tools_tokens,
        "total_input_tokens": total_input_tokens,
        "turn_count": turn_count,
        "max_output_tokens": max_output_tokens,
        "has_cache_hint": has_cache_hint,
        "stream": bool(body.get("stream", False)),
        "prompt_preview": "\n".join(preview_parts),
        "system_signature": system_joined[:300],
    }


def extract_actual_usage(provider: str, response_json: dict[str, Any] | None) -> tuple[int | None, int | None, int]:
    """Extract (input_tokens, output_tokens, cached_tokens) from OpenAI, Anthropic, or Gemini JSON."""
    if not isinstance(response_json, dict):
        return None, None, 0

    # OpenAI chat/completions & responses
    usage = response_json.get("usage")
    if isinstance(usage, dict):
        if "prompt_tokens" in usage or "completion_tokens" in usage:
            prompt_tok = int(usage.get("prompt_tokens") or 0)
            comp_tok = int(usage.get("completion_tokens") or 0)
            cached = int(((usage.get("prompt_tokens_details") or {}).get("cached_tokens")) or 0)
            return prompt_tok, comp_tok, cached
        if "input_tokens" in usage or "output_tokens" in usage:
            in_tok = int(usage.get("input_tokens") or 0)
            out_tok = int(usage.get("output_tokens") or 0)
            cached = int(usage.get("cache_read_input_tokens") or 0)
            return in_tok, out_tok, cached

    # Gemini usageMetadata
    meta = response_json.get("usageMetadata")
    if isinstance(meta, dict):
        in_tok = int(meta.get("promptTokenCount") or 0)
        out_tok = int(meta.get("candidatesTokenCount") or 0) + int(meta.get("thoughtsTokenCount") or 0)
        cached = int(meta.get("cachedContentTokenCount") or 0)
        return in_tok, out_tok, cached

    return None, None, 0


def compute_cost_usd(
    *,
    is_llm: bool,
    provider: str,
    path: str,
    model: str | None,
    input_tokens: int,
    output_tokens: int,
    cached_tokens: int = 0,
    payload_bytes: int = 0,
) -> float:
    """Calculate exact USD cost for either an LLM API call or a Cloud/SaaS API call."""
    if is_llm:
        pricing = lookup_model_pricing(provider, model)
        uncached_in = max(0, input_tokens - max(0, cached_tokens))
        in_cost = (uncached_in / 1_000_000.0) * pricing.input_per_1m
        cached_cost = (max(0, cached_tokens) / 1_000_000.0) * pricing.cached_input_per_1m
        out_cost = (max(0, output_tokens) / 1_000_000.0) * pricing.output_per_1m
        return round(in_cost + cached_cost + out_cost, 6)

    cloud_rule = lookup_cloud_pricing(provider, path)
    kb = payload_bytes / 1024.0
    return round(cloud_rule.per_call_usd + kb * cloud_rule.per_kb_usd, 6)


def estimate_worst_case_call_cost_usd(
    *,
    is_llm: bool,
    provider: str,
    path: str,
    model: str | None,
    input_tokens: int,
    max_output_tokens: int | None,
    payload_bytes: int = 0,
) -> float:
    """Estimate pre-flight worst-case cost of a single request before upstream responds."""
    if not is_llm:
        return compute_cost_usd(
            is_llm=False,
            provider=provider,
            path=path,
            model=model,
            input_tokens=0,
            output_tokens=0,
            payload_bytes=payload_bytes,
        )
    assumed_out = max_output_tokens if max_output_tokens is not None else 1024
    return compute_cost_usd(
        is_llm=True,
        provider=provider,
        path=path,
        model=model,
        input_tokens=input_tokens,
        output_tokens=assumed_out,
    )
