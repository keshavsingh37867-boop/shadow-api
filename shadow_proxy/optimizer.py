"""Active Cost-Saving Engine: TTL response cache, model auto-downgrade, token caps, and prompt sandbox."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import threading
import time
from collections import Counter, OrderedDict
from dataclasses import asdict, dataclass, field
from typing import Any

_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "can",
        "could",
        "do",
        "for",
        "from",
        "give",
        "how",
        "i",
        "in",
        "is",
        "it",
        "me",
        "my",
        "of",
        "on",
        "or",
        "our",
        "please",
        "show",
        "tell",
        "that",
        "the",
        "this",
        "to",
        "us",
        "we",
        "what",
        "with",
        "would",
        "you",
        "your",
    }
)
_WORD_RE = re.compile(r"[a-z0-9_]+")
_NUM_RE = re.compile(r"\b\d+\b")


def extract_prompt_text(body_json: dict[str, Any] | None) -> str:
    """Flatten LLM prompt fields into plain text for semantic similarity fingerprinting."""
    if not isinstance(body_json, dict):
        return ""
    parts: list[str] = []

    def _collect(val: Any) -> None:
        if isinstance(val, str):
            parts.append(val)
        elif isinstance(val, list):
            for item in val:
                _collect(item)
        elif isinstance(val, dict):
            if "text" in val and isinstance(val["text"], str):
                parts.append(val["text"])
            elif "content" in val:
                _collect(val["content"])
            elif "parts" in val:
                _collect(val["parts"])

    for key in ("system", "systemInstruction", "messages", "contents", "prompt", "input"):
        if key in body_json:
            _collect(body_json[key])
    return " ".join(parts).strip()


def build_semantic_signature(text: str) -> tuple[dict[str, float], frozenset[str]]:
    """Compute an L2-normalized sparse vector (words + char 4-grams) and exact numeric anchors."""
    lowered = text.lower().strip()
    if not lowered:
        return {}, frozenset()
    nums = frozenset(_NUM_RE.findall(lowered))
    raw_words = _WORD_RE.findall(lowered)
    content_words = [w for w in raw_words if w not in _STOPWORDS]
    if not content_words:
        content_words = raw_words

    counts: Counter[str] = Counter()
    for w in content_words:
        counts[f"w:{w}"] += 2.0
        if len(w) >= 4:
            for idx in range(len(w) - 3):
                counts[f"c:{w[idx : idx + 4]}"] += 0.6
    for i in range(len(content_words) - 1):
        counts[f"b:{content_words[i]}_{content_words[i + 1]}"] += 1.2

    norm = math.sqrt(sum(v * v for v in counts.values()))
    if norm <= 0.0:
        return {}, nums
    return {k: v / norm for k, v in counts.items()}, nums


def cosine_similarity(vec_a: dict[str, float], vec_b: dict[str, float]) -> float:
    """Compute cosine similarity between two L2-normalized sparse term vectors."""
    if not vec_a or not vec_b:
        return 0.0
    if len(vec_a) > len(vec_b):
        vec_a, vec_b = vec_b, vec_a
    return sum(val * vec_b[k] for k, val in vec_a.items() if k in vec_b)

from shadow_proxy.config import ProxyConfig
from shadow_proxy.detector import PreflightReport, normalize_path
from shadow_proxy.pricing import (
    analyze_llm_request_tokens,
    compute_cost_usd,
    lookup_model_pricing,
)


@dataclass
class CachedResponse:
    """Stored upstream response eligible for zero-cost replay."""

    cache_key: str
    status_code: int
    headers: list[tuple[str, str]]
    body_bytes: bytes
    model: str | None
    input_tokens: int
    output_tokens: int
    baseline_cost_usd: float
    created_at: float
    expires_at: float
    hit_count: int = 0
    semantic_scope: str = ""
    semantic_vec: dict[str, float] = field(default_factory=dict)
    semantic_nums: frozenset[str] = field(default_factory=frozenset)


class ResponseCache:
    """Thread-safe in-memory LRU + TTL cache with optional semantic near-duplicate matching."""

    def __init__(self, max_entries: int = 512) -> None:
        self.max_entries = max(1, max_entries)
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, CachedResponse] = OrderedDict()
        self._exact_hits: int = 0
        self._semantic_hits: int = 0

    @staticmethod
    def build_key(
        *,
        caller: str,
        provider: str,
        method: str,
        path: str,
        model: str | None,
        body_json: dict[str, Any] | None,
        raw_body: bytes,
    ) -> str:
        norm_path = normalize_path(path)
        query = path.split("?", 1)[1] if "?" in path else ""
        if body_json is not None:
            # Exclude volatile tracking fields but preserve semantic prompt + parameters
            cleaned = {
                k: v
                for k, v in sorted(body_json.items())
                if str(k).lower()
                not in {"request_id", "req_id", "trace_id", "timestamp", "ts", "nonce", "uuid"}
            }
            payload_sig = json.dumps(cleaned, sort_keys=True, separators=(",", ":"))
        else:
            payload_sig = raw_body.decode("utf-8", errors="ignore").strip()[:4000]
        raw_key = f"{caller}|{provider}|{method.upper()}|{norm_path}?{query}|{model or ''}|{payload_sig}"
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:24]

    @staticmethod
    def is_cacheable(
        *,
        method: str,
        provider: str,
        is_llm: bool,
        body_json: dict[str, Any] | None,
        req_headers: dict[str, str],
    ) -> bool:
        shadow_cache_hdr = req_headers.get("X-Shadow-Cache", "").strip().lower()
        if shadow_cache_hdr == "bypass":
            return False
        if "no-store" in req_headers.get("Cache-Control", "").lower():
            return False

        m = method.upper()
        if is_llm:
            if not isinstance(body_json, dict) or body_json.get("stream"):
                return False
            temp = body_json.get("temperature")
            if temp is not None:
                try:
                    if float(temp) > 0.35:
                        return False
                except (TypeError, ValueError):
                    return False
            return m == "POST"

        # Non-LLM Cloud APIs: cache GETs and deterministic search/read endpoints
        if m == "GET":
            return True
        if m == "POST" and provider in {"serper", "maps"}:
            return True
        return False

    def get(self, key: str, now: float | None = None) -> CachedResponse | None:
        ts = now if now is not None else time.time()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if ts > entry.expires_at:
                del self._entries[key]
                return None
            entry.hit_count += 1
            self._exact_hits += 1
            self._entries.move_to_end(key)
            return entry

    def lookup(
        self,
        key: str,
        *,
        semantic_enabled: bool = False,
        semantic_scope: str = "",
        semantic_vec: dict[str, float] | None = None,
        semantic_nums: frozenset[str] = frozenset(),
        similarity_threshold: float = 0.86,
        now: float | None = None,
    ) -> tuple[CachedResponse | None, str, float]:
        """Look up exact key first, then fall back to semantic cosine similarity within scope."""
        ts = now if now is not None else time.time()
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None:
                if ts > entry.expires_at:
                    del self._entries[key]
                else:
                    entry.hit_count += 1
                    self._exact_hits += 1
                    self._entries.move_to_end(key)
                    return entry, "exact", 1.0

            if not semantic_enabled or not semantic_vec or not semantic_scope:
                return None, "miss", 0.0

            best_entry: CachedResponse | None = None
            best_score = 0.0
            expired_keys: list[str] = []
            for k, cand in reversed(self._entries.items()):
                if ts > cand.expires_at:
                    expired_keys.append(k)
                    continue
                if cand.semantic_scope != semantic_scope:
                    continue
                if cand.semantic_nums != semantic_nums:
                    continue
                score = cosine_similarity(semantic_vec, cand.semantic_vec)
                if score >= similarity_threshold and score > best_score:
                    best_score = score
                    best_entry = cand

            for k in expired_keys:
                del self._entries[k]

            if best_entry is not None:
                best_entry.hit_count += 1
                self._semantic_hits += 1
                self._entries.move_to_end(best_entry.cache_key)
                return best_entry, "semantic", round(best_score, 3)

            return None, "miss", 0.0

    def put(self, entry: CachedResponse) -> None:
        with self._lock:
            self._entries[entry.cache_key] = entry
            self._entries.move_to_end(entry.cache_key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._exact_hits = 0
            self._semantic_hits = 0

    def stats(self) -> dict[str, int]:
        now = time.time()
        with self._lock:
            expired = [k for k, v in self._entries.items() if now > v.expires_at]
            for k in expired:
                del self._entries[k]
            return {
                "cached_entries": len(self._entries),
                "total_cache_hits": sum(v.hit_count for v in self._entries.values()),
                "exact_hits": self._exact_hits,
                "semantic_hits": self._semantic_hits,
            }


@dataclass
class OptimizationPlan:
    """Result of active pre-flight cost optimizations applied to an outbound request."""

    original_model: str | None
    executed_model: str | None
    modified_body: dict[str, Any] | None
    modified_raw_body: bytes
    optimizations_applied: list[str] = field(default_factory=list)
    estimated_input_tokens_after: int = 0
    saved_tokens_est: int = 0

    def summary_tag(self) -> str:
        return ",".join(self.optimizations_applied)


def build_optimization_plan(
    *,
    provider: str,
    path: str,
    body_json: dict[str, Any] | None,
    raw_body: bytes,
    token_analysis: dict[str, Any],
    report: PreflightReport,
    config: ProxyConfig,
) -> OptimizationPlan:
    """Apply safe active cost-reduction rewrites when enabled and not in read-only audit mode."""
    original_model = report.model
    if (
        not report.is_llm
        or not isinstance(body_json, dict)
        or config.mode == "audit"
    ):
        return OptimizationPlan(
            original_model=original_model,
            executed_model=original_model,
            modified_body=body_json,
            modified_raw_body=raw_body,
            estimated_input_tokens_after=report.estimated_input_tokens,
        )

    updated = copy.deepcopy(body_json)
    applied: list[str] = []
    executed_model = original_model
    finding_ids = {f.rule_id for f in report.findings}

    # 1. Auto-downgrade flagship/reasoning models on small trivial prompts
    if config.auto_downgrade_enabled and "model_overprovisioning" in finding_ids:
        pricing = lookup_model_pricing(provider, original_model)
        if pricing.recommended_downgrade:
            if "model" in updated:
                updated["model"] = pricing.recommended_downgrade
            executed_model = pricing.recommended_downgrade
            applied.append(f"model_downgrade:{original_model}->{executed_model}")

    # 2. Enforce safe max_tokens cap when omitted on expensive models
    if config.auto_cap_tokens_enabled and "unbounded_max_tokens" in finding_ids:
        cap = int(config.default_safe_max_tokens)
        if provider == "gemini":
            gen_cfg = updated.setdefault("generationConfig", {})
            if isinstance(gen_cfg, dict) and not gen_cfg.get("maxOutputTokens"):
                gen_cfg["maxOutputTokens"] = cap
                applied.append(f"max_tokens_cap:{cap}")
        else:
            if not updated.get("max_tokens") and not updated.get("max_completion_tokens"):
                updated["max_tokens"] = cap
                applied.append(f"max_tokens_cap:{cap}")

    # 3. Trim runaway chat history into a compact sliding window when enabled
    if (
        config.auto_trim_history_enabled
        and "unbounded_context_history" in finding_ids
        and isinstance(updated.get("messages"), list)
    ):
        msgs = updated["messages"]
        sys_msgs = [m for m in msgs if isinstance(m, dict) and m.get("role") in {"system", "developer"}]
        other_msgs = [m for m in msgs if isinstance(m, dict) and m.get("role") not in {"system", "developer"}]
        if len(other_msgs) > 8:
            dropped = len(other_msgs) - 6
            summary_note = {
                "role": "system",
                "content": f"[Shadow API compressed {dropped} older conversation turns to prevent O(N^2) context bloat.]",
            }
            updated["messages"] = [*sys_msgs, summary_note, *other_msgs[-6:]]
            applied.append(f"history_trimmed:{dropped}_turns")

    if not applied:
        return OptimizationPlan(
            original_model=original_model,
            executed_model=original_model,
            modified_body=body_json,
            modified_raw_body=raw_body,
            estimated_input_tokens_after=report.estimated_input_tokens,
        )

    new_raw = json.dumps(updated).encode("utf-8")
    new_tok_info = analyze_llm_request_tokens(provider, path, updated)
    after_in = int(new_tok_info["total_input_tokens"])
    saved_tok = max(0, report.estimated_input_tokens - after_in)

    return OptimizationPlan(
        original_model=original_model,
        executed_model=executed_model,
        modified_body=updated,
        modified_raw_body=new_raw,
        optimizations_applied=applied,
        estimated_input_tokens_after=after_in,
        saved_tokens_est=saved_tok,
    )


def preview_prompt_optimization(
    *,
    provider: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    history_turns: int,
    max_tokens: int | None,
    monthly_calls: int,
    config: ProxyConfig,
) -> dict[str, Any]:
    """Simulate Before vs After optimization impact for the interactive Prompt Optimizer Sandbox."""
    messages: list[dict[str, str]] = []
    if system_prompt.strip():
        messages.append({"role": "system", "content": system_prompt.strip()})
    for i in range(max(0, min(60, history_turns))):
        role = "user" if i % 2 == 0 else "assistant"
        messages.append(
            {
                "role": role,
                "content": f"Historical turn {i + 1}: extended discussion context carried forward across turns. " * 8,
            }
        )
    messages.append({"role": "user", "content": user_prompt.strip() or "Classify this ticket."})

    raw_payload: dict[str, Any] = {"model": model, "messages": messages}
    if max_tokens is not None and max_tokens > 0:
        raw_payload["max_tokens"] = max_tokens

    tok_before = analyze_llm_request_tokens(provider, "/v1/chat/completions", raw_payload)
    in_before = int(tok_before["total_input_tokens"])
    assumed_out = min(max_tokens or 180, 180)
    cost_before_call = compute_cost_usd(
        is_llm=True,
        provider=provider,
        path="/v1/chat/completions",
        model=model,
        input_tokens=in_before,
        output_tokens=assumed_out,
    )

    # Build optimized candidate
    pricing = lookup_model_pricing(provider, model)
    opt_model = model
    notes: list[str] = []
    opt_payload = copy.deepcopy(raw_payload)

    if (
        pricing.tier in {"flagship", "reasoning"}
        and pricing.recommended_downgrade
        and in_before <= config.thresholds.overprovision_max_input_tokens
        and (max_tokens is None or max_tokens <= config.thresholds.overprovision_max_output_tokens)
    ):
        opt_model = pricing.recommended_downgrade
        opt_payload["model"] = opt_model
        notes.append(f"Downgraded over-provisioned model '{model}' -> '{opt_model}'")

    cached_tok = 0
    sys_tok = int(tok_before["system_tokens"])
    if sys_tok >= config.thresholds.system_prompt_bloat_tokens:
        cached_tok = int(sys_tok * 0.85)
        if provider == "anthropic":
            opt_payload["system"] = [
                {
                    "type": "text",
                    "text": system_prompt.strip(),
                    "cache_control": {"type": "ephemeral"},
                }
            ]
            opt_payload["messages"] = [m for m in messages if m["role"] != "system"]
        notes.append(f"Enabled prompt caching on ~{sys_tok:,}-token static system prompt")

    if len(messages) >= config.thresholds.history_turn_threshold and tok_before["history_tokens"] >= 500:
        sys_only = [m for m in opt_payload["messages"] if m["role"] == "system"]
        non_sys = [m for m in opt_payload["messages"] if m["role"] != "system"]
        opt_payload["messages"] = [
            *sys_only,
            {"role": "system", "content": "[Compact rolling summary of earlier turns]"},
            *non_sys[-4:],
        ]
        notes.append(f"Trimmed {len(non_sys) - 4} historical turns via sliding window")

    if max_tokens is None or max_tokens >= config.thresholds.unbounded_max_tokens_warn:
        opt_payload["max_tokens"] = config.default_safe_max_tokens
        notes.append(f"Added max_tokens={config.default_safe_max_tokens} guardrail")

    tok_after = analyze_llm_request_tokens(provider, "/v1/chat/completions", opt_payload)
    in_after = int(tok_after["total_input_tokens"])
    cost_after_call = compute_cost_usd(
        is_llm=True,
        provider=provider,
        path="/v1/chat/completions",
        model=opt_model,
        input_tokens=in_after,
        output_tokens=assumed_out,
        cached_tokens=min(cached_tok, in_after),
    )

    calls = max(1, monthly_calls)
    before_monthly = round(cost_before_call * calls, 2)
    after_monthly = round(cost_after_call * calls, 2)
    monthly_savings = round(max(0.0, before_monthly - after_monthly), 2)
    savings_pct = round(((before_monthly - after_monthly) / before_monthly) * 100.0, 1) if before_monthly > 0 else 0.0

    return {
        "before": {
            "model": model,
            "input_tokens": in_before,
            "system_tokens": tok_before["system_tokens"],
            "history_tokens": tok_before["history_tokens"],
            "user_tokens": tok_before["user_tokens"],
            "cost_per_call_usd": cost_before_call,
            "monthly_usd": before_monthly,
        },
        "after": {
            "model": opt_model,
            "input_tokens": in_after,
            "cached_tokens": min(cached_tok, in_after),
            "cost_per_call_usd": cost_after_call,
            "monthly_usd": after_monthly,
        },
        "monthly_savings_usd": monthly_savings,
        "savings_pct": savings_pct,
        "optimizations": notes or ["Prompt is already well-optimized!"],
        "optimized_payload": opt_payload,
    }
