"""Anomaly, rogue-loop, prompt-bloat, and bill-spike detection engine."""

from __future__ import annotations

import hashlib
import json
import re
import statistics
import threading
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from typing import Any

from shadow_proxy.config import DetectionThresholds
from shadow_proxy.pricing import (
    compute_cost_usd,
    estimate_worst_case_call_cost_usd,
    lookup_cloud_pricing,
    lookup_model_pricing,
)

_VOLATILE_KEYS = {
    "request_id",
    "req_id",
    "trace_id",
    "correlation_id",
    "idempotency_key",
    "timestamp",
    "ts",
    "nonce",
    "uuid",
    "client_ts",
}
_WS_RE = re.compile(r"\s+")


@dataclass
class Finding:
    """Single actionable anomaly or optimization finding."""

    rule_id: str
    category: str  # "loop", "prompt", "budget", "cloud"
    severity: str  # "info", "warning", "high", "critical"
    title: str
    summary: str
    recommendation: str
    estimated_waste_usd: float = 0.0
    estimated_monthly_savings_usd: float = 0.0
    suggested_fix_snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PreflightReport:
    """Result of evaluating a request prior to (or alongside) upstream execution."""

    fingerprint: str
    system_hash: str
    caller: str
    environment: str
    provider: str
    normalized_path: str
    model: str | None
    is_llm: bool
    blocked: bool = False
    block_reason: str | None = None
    block_detail: str | None = None
    retry_after_seconds: int = 0
    prompt_efficiency_score: int = 100
    estimated_input_tokens: int = 0
    estimated_typical_cost_usd: float = 0.0
    worst_case_cost_usd: float = 0.0
    projected_hourly_burn_usd: float = 0.0
    projected_daily_burn_usd: float = 0.0
    loop_repeat_count: int = 1
    caller_rpm: int = 1
    baseline_z_score: float = 0.0
    baseline_mean_slice_calls: float = 0.0
    findings: list[Finding] = field(default_factory=list)

    def max_severity(self) -> str:
        order = {"none": 0, "info": 1, "warning": 2, "high": 3, "critical": 4}
        best = "none"
        for f in self.findings:
            if order.get(f.severity, 0) > order.get(best, 0):
                best = f.severity
        return best

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        data["max_severity"] = self.max_severity()
        return data


def normalize_path(path: str) -> str:
    """Strip query params and normalize numeric/UUID path segments for grouping."""
    clean = path.split("?", 1)[0]
    clean = re.sub(
        r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        "/:uuid",
        clean,
    )
    clean = re.sub(r"/\d+(?=/|$)", "/:id", clean)
    return clean or "/"


def _canonicalize_payload(obj: Any) -> Any:
    """Normalize JSON payloads by stripping volatile tracking keys and collapsing whitespace."""
    if isinstance(obj, dict):
        return {
            str(k): _canonicalize_payload(v)
            for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))
            if str(k).lower() not in _VOLATILE_KEYS
        }
    if isinstance(obj, list):
        return [_canonicalize_payload(item) for item in obj]
    if isinstance(obj, str):
        return _WS_RE.sub(" ", obj.strip())
    return obj


def compute_request_fingerprint(
    caller: str,
    provider: str,
    path: str,
    model: str | None,
    body_json: dict[str, Any] | None,
    raw_body: bytes,
) -> str:
    """Create a stable fingerprint for detecting duplicate/looping requests."""
    norm_path = normalize_path(path)
    if body_json is not None:
        canonical = json.dumps(_canonicalize_payload(body_json), sort_keys=True, separators=(",", ":"))
    else:
        canonical = _WS_RE.sub(" ", raw_body.decode("utf-8", errors="ignore").strip())[:2000]
    seed = f"{caller}|{provider}|{norm_path}|{model or ''}|{canonical}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:20]


def compute_system_hash(system_signature: str, tools_tokens: int) -> str:
    """Hash static system/tool scaffolding to identify repeated uncached context."""
    if not system_signature and tools_tokens == 0:
        return ""
    seed = f"{system_signature}|{tools_tokens}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


class AnomalyDetector:
    """Stateful sliding-window detector for loops, prompt bloat, retry storms, and burn spikes."""

    def __init__(self, thresholds: DetectionThresholds) -> None:
        self.thresholds = thresholds
        self._lock = threading.Lock()
        self._fingerprint_hits: dict[str, deque[float]] = defaultdict(deque)
        self._caller_endpoint_hits: dict[tuple[str, str, str], deque[float]] = defaultdict(deque)
        self._error_hits: dict[tuple[str, str, str], deque[float]] = defaultdict(deque)
        self._system_hash_hits: dict[str, deque[float]] = defaultdict(deque)
        self._spend_events: deque[tuple[float, float]] = deque()  # (timestamp, usd)
        self._daily_spend_usd: float = 0.0
        self._daily_spend_day: str = ""
        self._service_daily_spend: dict[str, float] = defaultdict(float)
        self._service_budgets: dict[str, float] = {}
        self._baseline_slices: dict[str, deque[list[int]]] = defaultdict(lambda: deque(maxlen=36))
        self._blocked_callers: set[str] = set()
        self._muted_fingerprints: set[str] = set()

    def seed_daily_spend(
        self, day_utc: str, total_usd: float, per_caller_usd: dict[str, float] | None = None
    ) -> None:
        """Seed today's global and per-service spend from persistent storage on startup."""
        with self._lock:
            self._daily_spend_day = day_utc
            self._daily_spend_usd = max(0.0, float(total_usd))
            self._service_daily_spend.clear()
            if per_caller_usd:
                for caller, amt in per_caller_usd.items():
                    self._service_daily_spend[caller] = max(0.0, float(amt))

    def set_service_budget(self, caller: str, daily_budget_usd: float | None) -> None:
        with self._lock:
            if daily_budget_usd is None or daily_budget_usd <= 0:
                self._service_budgets.pop(caller, None)
            else:
                self._service_budgets[caller] = float(daily_budget_usd)

    def set_service_budgets(self, budgets: dict[str, float]) -> None:
        with self._lock:
            self._service_budgets = {
                str(k): float(v) for k, v in budgets.items() if float(v) > 0
            }

    def get_service_budgets(self) -> dict[str, float]:
        with self._lock:
            return dict(self._service_budgets)

    def set_caller_blocked(self, caller: str, blocked: bool) -> None:
        with self._lock:
            if blocked:
                self._blocked_callers.add(caller)
            else:
                self._blocked_callers.discard(caller)

    def get_blocked_callers(self) -> list[str]:
        with self._lock:
            return sorted(self._blocked_callers)

    def mute_fingerprint(self, fingerprint: str, muted: bool = True) -> None:
        with self._lock:
            if muted:
                self._muted_fingerprints.add(fingerprint)
            else:
                self._muted_fingerprints.discard(fingerprint)

    def reset_runtime_state(self) -> None:
        """Clear sliding windows (useful for fresh demos or tests)."""
        with self._lock:
            self._fingerprint_hits.clear()
            self._caller_endpoint_hits.clear()
            self._error_hits.clear()
            self._system_hash_hits.clear()
            self._spend_events.clear()
            self._daily_spend_usd = 0.0
            self._service_daily_spend.clear()
            self._baseline_slices.clear()
            self._blocked_callers.clear()
            self._muted_fingerprints.clear()

    @staticmethod
    def _prune_window(bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

    def _current_day_utc(self, now: float) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime(now))

    def _compute_burn_locked(self, now: float) -> tuple[float, float, float]:
        """Return (last_60s_spend, projected_hourly_usd, projected_daily_usd)."""
        cutoff_60s = now - 60.0
        while self._spend_events and self._spend_events[0][0] < now - 3600.0:
            self._spend_events.popleft()
        last_60s = sum(cost for ts, cost in self._spend_events if ts >= cutoff_60s)
        last_5m = sum(cost for ts, cost in self._spend_events if ts >= now - 300.0)
        # Blend instantaneous 1-min spike with 5-min sustained burn to project hourly spend
        hourly_from_1m = last_60s * 60.0
        hourly_from_5m = last_5m * 12.0
        projected_hourly = round(max(hourly_from_1m, hourly_from_5m), 4)
        projected_daily = round(projected_hourly * 24.0, 2)
        return round(last_60s, 6), projected_hourly, projected_daily

    def inspect_request(
        self,
        *,
        caller: str,
        environment: str,
        provider: str,
        path: str,
        body_json: dict[str, Any] | None,
        raw_body: bytes,
        token_analysis: dict[str, Any],
        protection_mode: str,
        kill_switch_active: bool = False,
        now: float | None = None,
    ) -> PreflightReport:
        """Analyze an incoming API request for loops, prompt waste, and budget spikes."""
        ts = now if now is not None else time.time()
        norm_path = normalize_path(path)
        is_llm = bool(token_analysis.get("is_llm"))
        model = token_analysis.get("model")
        input_tokens = int(token_analysis.get("total_input_tokens") or 0)
        max_out = token_analysis.get("max_output_tokens")

        fingerprint = compute_request_fingerprint(
            caller, provider, path, model, body_json, raw_body
        )
        system_hash = compute_system_hash(
            str(token_analysis.get("system_signature") or ""),
            int(token_analysis.get("tools_tokens") or 0),
        )
        worst_case_cost = estimate_worst_case_call_cost_usd(
            is_llm=is_llm,
            provider=provider,
            path=path,
            model=model,
            input_tokens=input_tokens,
            max_output_tokens=max_out,
            payload_bytes=len(raw_body),
        )
        est_typical_cost = compute_cost_usd(
            is_llm=is_llm,
            provider=provider,
            path=path,
            model=model,
            input_tokens=input_tokens,
            output_tokens=min(max_out or 250, 250),
            payload_bytes=len(raw_body),
        )

        findings: list[Finding] = []
        blocked = False
        block_reason: str | None = None
        block_detail: str | None = None
        retry_after = 0

        with self._lock:
            today = self._current_day_utc(ts)
            if self._daily_spend_day != today:
                self._daily_spend_day = today
                self._daily_spend_usd = 0.0
                self._service_daily_spend.clear()

            # Adaptive baseline slice tracking per caller
            slice_sec = max(2, int(self.thresholds.baseline_slice_seconds))
            cur_slice = int(ts // slice_sec)
            b_slices = self._baseline_slices[caller]
            if b_slices and b_slices[-1][0] == cur_slice:
                b_slices[-1][1] += 1
            else:
                if b_slices:
                    last_slice = b_slices[-1][0]
                    gap = min(cur_slice - last_slice - 1, 6)
                    for g in range(1, max(0, gap) + 1):
                        b_slices.append([last_slice + g, 0])
                b_slices.append([cur_slice, 1])

            cur_slice_count = b_slices[-1][1]
            hist_counts = [entry[1] for entry in list(b_slices)[:-1]]
            baseline_z = 0.0
            baseline_mean = 0.0
            if len(hist_counts) >= self.thresholds.baseline_min_slices:
                baseline_mean = statistics.fmean(hist_counts)
                std = statistics.pstdev(hist_counts) if len(hist_counts) > 1 else 0.0
                eff_std = max(std, 0.5)
                baseline_z = round((cur_slice_count - baseline_mean) / eff_std, 2)

            service_cap = self._service_budgets.get(caller)
            service_spend_so_far = self._service_daily_spend.get(caller, 0.0)

            if kill_switch_active:
                blocked = True
                block_reason = "kill_switch"
                block_detail = "Emergency Kill Switch is active — outbound API calls are paused."
                retry_after = 60

            if caller in self._blocked_callers and not blocked:
                blocked = True
                block_reason = "caller_blocked"
                block_detail = f"Caller '{caller}' was manually quarantined by a developer."
                retry_after = 60

            # Track sliding windows
            fp_bucket = self._fingerprint_hits[fingerprint]
            self._prune_window(fp_bucket, ts - self.thresholds.loop_window_seconds)
            fp_bucket.append(ts)
            loop_count = len(fp_bucket)

            ep_key = (caller, provider, norm_path)
            ep_bucket = self._caller_endpoint_hits[ep_key]
            self._prune_window(ep_bucket, ts - self.thresholds.velocity_window_seconds)
            ep_bucket.append(ts)
            caller_rpm = len(ep_bucket)

            err_bucket = self._error_hits[ep_key]
            self._prune_window(err_bucket, ts - self.thresholds.retry_storm_window_seconds)
            recent_errors = len(err_bucket)

            sys_repeat_count = 0
            if system_hash:
                sys_bucket = self._system_hash_hits[system_hash]
                self._prune_window(sys_bucket, ts - 600.0)
                sys_bucket.append(ts)
                sys_repeat_count = len(sys_bucket)

            _, projected_hourly, projected_daily = self._compute_burn_locked(ts)
            daily_spend_so_far = self._daily_spend_usd
            is_muted = fingerprint in self._muted_fingerprints

        # Add instantaneous call contribution to burn projection if looping
        if loop_count >= 2:
            loop_rate_per_hr = (loop_count / max(1, self.thresholds.loop_window_seconds)) * 3600.0
            projected_hourly = round(max(projected_hourly, loop_rate_per_hr * est_typical_cost), 4)
            projected_daily = round(projected_hourly * 24.0, 2)

        if not is_muted:
            # 1. Rogue loop detection (identical / canonicalized repeated requests)
            if loop_count >= self.thresholds.loop_repeat_threshold:
                wasted = round((loop_count - 1) * est_typical_cost, 5)
                monthly_projected = round(
                    max(est_typical_cost, 0.0005)
                    * (loop_count / max(1, self.thresholds.loop_window_seconds))
                    * 3600
                    * 24,
                    2,
                )
                findings.append(
                    Finding(
                        rule_id="rogue_loop",
                        category="loop",
                        severity="critical",
                        title=f"Rogue loop detected ({loop_count} identical calls in {self.thresholds.loop_window_seconds}s)",
                        summary=(
                            f"Service '{caller}' sent {loop_count} near-identical requests to "
                            f"{provider}{norm_path} within {self.thresholds.loop_window_seconds}s "
                            f"(fingerprint {fingerprint[:8]})."
                        ),
                        recommendation=(
                            "Deduplicate outbound requests with an idempotency key or memoize identical "
                            "prompts; check for recursive agent loops or missing React useEffect dependencies."
                        ),
                        estimated_waste_usd=wasted,
                        estimated_monthly_savings_usd=monthly_projected,
                        suggested_fix_snippet=(
                            "// Add deduplication + loop breaker:\n"
                            "if (inFlightCache.has(promptHash)) return inFlightCache.get(promptHash);\n"
                            "if (attemptCount > 3) throw new Error('Circuit breaker tripped');"
                        ),
                    )
                )
                if protection_mode == "enforce" and not blocked:
                    blocked = True
                    block_reason = "rogue_loop"
                    block_detail = (
                        f"Circuit breaker tripped: {loop_count} identical calls from '{caller}' "
                        f"in {self.thresholds.loop_window_seconds}s."
                    )
                    retry_after = self.thresholds.loop_window_seconds

            # 2. Retry storm (repeated 429 / 5xx errors in tight loop)
            if recent_errors >= self.thresholds.retry_storm_threshold:
                findings.append(
                    Finding(
                        rule_id="retry_storm",
                        category="loop",
                        severity="critical" if recent_errors >= self.thresholds.retry_storm_threshold + 2 else "high",
                        title=f"Upstream retry storm ({recent_errors} errors in {self.thresholds.retry_storm_window_seconds}s)",
                        summary=(
                            f"'{caller}' keeps retrying {provider}{norm_path} immediately after "
                            f"{recent_errors} recent 429/5xx failures."
                        ),
                        recommendation=(
                            "Implement capped exponential backoff with jitter and honor upstream "
                            "Retry-After headers; never auto-retry 400/401/403 client errors."
                        ),
                        estimated_waste_usd=round(recent_errors * est_typical_cost, 5),
                        estimated_monthly_savings_usd=round(recent_errors * est_typical_cost * 300, 2),
                        suggested_fix_snippet=(
                            "await backoffWithJitter(attempt, { baseMs: 500, maxMs: 16000, maxRetries: 3 });"
                        ),
                    )
                )
                if protection_mode == "enforce" and not blocked:
                    blocked = True
                    block_reason = "retry_storm"
                    block_detail = (
                        f"Circuit breaker paused retries after {recent_errors} recent upstream failures."
                    )
                    retry_after = 15

            # 3. High caller velocity burst (even with distinct prompts/queries)
            if caller_rpm >= self.thresholds.velocity_call_threshold:
                is_crit = caller_rpm >= int(self.thresholds.velocity_call_threshold * 1.5)
                findings.append(
                    Finding(
                        rule_id="velocity_spike",
                        category="loop",
                        severity="critical" if is_crit else "high",
                        title=f"Unusual call burst ({caller_rpm} calls/min from '{caller}')",
                        summary=(
                            f"'{caller}' hit {caller_rpm} requests/min to {provider}{norm_path} "
                            f"(projected ${projected_hourly:.2f}/hr burn)."
                        ),
                        recommendation=(
                            "Add a per-tenant rate limiter or batch items instead of issuing one API "
                            "call per loop iteration (N+1 API anti-pattern)."
                        ),
                        estimated_waste_usd=round(caller_rpm * est_typical_cost * 0.5, 5),
                        estimated_monthly_savings_usd=round(projected_hourly * 24 * 0.5, 2),
                    )
                )
                if protection_mode == "enforce" and is_crit and not blocked:
                    blocked = True
                    block_reason = "velocity_spike"
                    block_detail = f"Rate guard tripped: {caller_rpm} calls/min from '{caller}'."
                    retry_after = 30

            # 4. Cloud API duplicate call caching opportunity
            if not is_llm and loop_count >= 2 and loop_count < self.thresholds.loop_repeat_threshold:
                cloud_rule = lookup_cloud_pricing(provider, path)
                findings.append(
                    Finding(
                        rule_id="duplicate_cloud_call",
                        category="cloud",
                        severity="warning",
                        title=f"Repeated uncached {cloud_rule.description} call (x{loop_count})",
                        summary=(
                            f"Identical request to {provider}{norm_path} repeated {loop_count} times "
                            f"within {self.thresholds.loop_window_seconds}s (${cloud_rule.per_call_usd:.4f}/call)."
                        ),
                        recommendation=(
                            "Cache deterministic third-party Cloud API responses in Redis or memory "
                            "for 5–60 minutes to eliminate duplicate billing."
                        ),
                        estimated_waste_usd=round((loop_count - 1) * cloud_rule.per_call_usd, 5),
                        estimated_monthly_savings_usd=round(cloud_rule.per_call_usd * 5000, 2),
                    )
                )

        # 5. Unoptimized Prompt Analysis (for LLM calls)
        efficiency_penalty = 0
        if is_llm:
            pricing = lookup_model_pricing(provider, model)
            sys_tokens = int(token_analysis.get("system_tokens") or 0)
            hist_tokens = int(token_analysis.get("history_tokens") or 0)
            tools_tokens = int(token_analysis.get("tools_tokens") or 0)
            turn_count = int(token_analysis.get("turn_count") or 0)
            has_cache_hint = bool(token_analysis.get("has_cache_hint"))

            # 5a. Large uncached system prompt
            if sys_tokens >= self.thresholds.system_prompt_bloat_tokens and not has_cache_hint:
                per_call_waste = (sys_tokens * 0.75 / 1_000_000.0) * pricing.input_per_1m
                monthly_savings = round(per_call_waste * 15_000, 2)
                efficiency_penalty += 28
                sev = "high" if sys_repeat_count >= 2 or sys_tokens >= 3500 else "warning"
                findings.append(
                    Finding(
                        rule_id="system_prompt_bloat",
                        category="prompt",
                        severity=sev,
                        title=f"Uncached oversized system prompt (~{sys_tokens:,} tokens)",
                        summary=(
                            f"Sending ~{sys_tokens:,} uncached system tokens on every request "
                            f"(seen {sys_repeat_count}x recently) wastes ~75% of static prefix spend."
                        ),
                        recommendation=(
                            "Enable provider Prompt Caching (cache_control / cachedContent) or trim "
                            "static examples/docs into a RAG retrieval step."
                        ),
                        estimated_waste_usd=round(per_call_waste, 5),
                        estimated_monthly_savings_usd=monthly_savings,
                        suggested_fix_snippet=(
                            'system: [{ type: "text", text: SYSTEM_PROMPT, cache_control: { type: "ephemeral" } }]'
                        ),
                    )
                )

            # 5b. Unbounded conversation history
            if (
                turn_count >= self.thresholds.history_turn_threshold
                and hist_tokens >= self.thresholds.history_token_threshold
            ):
                per_call_waste = (hist_tokens * 0.65 / 1_000_000.0) * pricing.input_per_1m
                efficiency_penalty += 26
                findings.append(
                    Finding(
                        rule_id="unbounded_context_history",
                        category="prompt",
                        severity="high",
                        title=f"Unbounded chat history ({turn_count} turns, ~{hist_tokens:,} tokens)",
                        summary=(
                            f"Re-sending {turn_count} historical messages (~{hist_tokens:,} tokens) "
                            "creates quadratic O(N²) token growth as sessions continue."
                        ),
                        recommendation=(
                            "Keep only the last 6–8 turns plus a compact rolling summary of older turns."
                        ),
                        estimated_waste_usd=round(per_call_waste, 5),
                        estimated_monthly_savings_usd=round(per_call_waste * 12_000, 2),
                        suggested_fix_snippet=(
                            "messages = [systemMsg, summaryMsg, ...messages.slice(-6)];"
                        ),
                    )
                )

            # 5c. Flagship model over-provisioning on short/trivial prompt
            if (
                pricing.tier in {"flagship", "reasoning"}
                and pricing.recommended_downgrade
                and input_tokens <= self.thresholds.overprovision_max_input_tokens
                and (max_out is None or max_out <= self.thresholds.overprovision_max_output_tokens)
            ):
                alt = lookup_model_pricing(provider, pricing.recommended_downgrade)
                cur_est = compute_cost_usd(
                    is_llm=True,
                    provider=provider,
                    path=path,
                    model=pricing.model,
                    input_tokens=input_tokens,
                    output_tokens=max_out or 80,
                )
                alt_est = compute_cost_usd(
                    is_llm=True,
                    provider=provider,
                    path=path,
                    model=alt.model,
                    input_tokens=input_tokens,
                    output_tokens=max_out or 80,
                )
                savings = max(0.0, cur_est - alt_est)
                pct = int(round((savings / cur_est) * 100)) if cur_est > 0 else 85
                efficiency_penalty += 22
                findings.append(
                    Finding(
                        rule_id="model_overprovisioning",
                        category="prompt",
                        severity="warning",
                        title=f"Over-provisioned model '{pricing.model}' for {input_tokens}-token prompt",
                        summary=(
                            f"Using flagship '{pricing.model}' for a small {input_tokens}-token task; "
                            f"routing to '{alt.model}' saves ~{pct}% per request."
                        ),
                        recommendation=(
                            f"Route short classification, extraction, or routing prompts to '{alt.model}'."
                        ),
                        estimated_waste_usd=round(savings, 6),
                        estimated_monthly_savings_usd=round(savings * 50_000, 2),
                        suggested_fix_snippet=f'model: "{alt.model}" // saves ~{pct}% vs {pricing.model}',
                    )
                )

            # 5d. Bloated tool / function JSON schemas
            if (
                tools_tokens >= self.thresholds.tool_schema_min_tokens
                and input_tokens > 0
                and (tools_tokens / input_tokens) >= self.thresholds.tool_schema_ratio_threshold
            ):
                per_call_waste = (tools_tokens * 0.6 / 1_000_000.0) * pricing.input_per_1m
                efficiency_penalty += 18
                ratio_pct = int(round((tools_tokens / input_tokens) * 100))
                findings.append(
                    Finding(
                        rule_id="tool_schema_bloat",
                        category="prompt",
                        severity="warning",
                        title=f"Tool schemas consume {ratio_pct}% of prompt (~{tools_tokens:,} tokens)",
                        summary=(
                            f"Tool/function JSON definitions (~{tools_tokens:,} tokens) dominate "
                            f"the actual prompt (~{input_tokens:,} total tokens)."
                        ),
                        recommendation=(
                            "Send only the 2–4 tools relevant to the user's intent via dynamic tool retrieval."
                        ),
                        estimated_waste_usd=round(per_call_waste, 5),
                        estimated_monthly_savings_usd=round(per_call_waste * 15_000, 2),
                    )
                )

            # 5e. Unbounded max_tokens on expensive model
            if pricing.tier in {"flagship", "reasoning"} and (
                max_out is None or max_out >= self.thresholds.unbounded_max_tokens_warn
            ):
                efficiency_penalty += 12
                cap_desc = "unset (unbounded)" if max_out is None else f"{max_out:,}"
                findings.append(
                    Finding(
                        rule_id="unbounded_max_tokens",
                        category="prompt",
                        severity="info" if max_out is None and worst_case_cost < 0.05 else "warning",
                        title=f"High/uncapped max_tokens ({cap_desc}) on {pricing.model}",
                        summary=(
                            f"Worst-case single-call completion exposure is ${worst_case_cost:.4f} "
                            f"because max_tokens is {cap_desc}."
                        ),
                        recommendation="Set an explicit max_tokens cap matched to expected UI response length.",
                        estimated_waste_usd=0.0,
                        suggested_fix_snippet='max_tokens: 600, // cap runaway generation cost',
                    )
                )

        # 6. Budget & burn-rate warnings
        if worst_case_cost >= self.thresholds.single_call_cost_warn_usd:
            findings.append(
                Finding(
                    rule_id="single_call_cost_spike",
                    category="budget",
                    severity="high",
                    title=f"Expensive single request (worst-case ${worst_case_cost:.3f})",
                    summary=(
                        f"Single call to {provider}{norm_path} has worst-case cost ${worst_case_cost:.4f} "
                        f"(threshold ${self.thresholds.single_call_cost_warn_usd:.2f})."
                    ),
                    recommendation="Reduce prompt context or lower max_tokens before deploying to production.",
                    estimated_waste_usd=round(worst_case_cost * 0.5, 5),
                )
            )

        if projected_hourly >= self.thresholds.hourly_burn_warn_usd:
            is_crit_burn = projected_hourly >= self.thresholds.hourly_burn_critical_usd
            findings.append(
                Finding(
                    rule_id="hourly_burn_spike",
                    category="budget",
                    severity="critical" if is_crit_burn else "high",
                    title=f"Bill spike alert: projected ${projected_hourly:.2f}/hr (${projected_daily:.0f}/day)",
                    summary=(
                        f"Current API velocity projects ${projected_hourly:.2f}/hr spend, exceeding "
                        f"the ${self.thresholds.hourly_burn_warn_usd:.2f}/hr alert threshold."
                    ),
                    recommendation="Inspect top callers immediately or switch Shadow API to 'enforce' mode.",
                    estimated_waste_usd=round(projected_hourly / 60.0, 4),
                )
            )

        # 3b. Adaptive Baseline Z-Score Surge (catches sudden spikes relative to service's normal rate)
        if (
            not is_muted
            and baseline_z >= self.thresholds.baseline_zscore_threshold
            and cur_slice_count >= self.thresholds.baseline_min_calls_in_slice
            and cur_slice_count >= max(2.5 * baseline_mean, 4.0)
        ):
            is_crit_z = baseline_z >= 5.0
            findings.append(
                Finding(
                    rule_id="baseline_spike",
                    category="loop",
                    severity="critical" if is_crit_z else "high",
                    title=f"Adaptive baseline surge ({baseline_z:.1f}σ above '{caller}' norm)",
                    summary=(
                        f"'{caller}' jumped to {cur_slice_count} calls in {self.thresholds.baseline_slice_seconds}s "
                        f"(learned baseline: {baseline_mean:.1f}/slice, z={baseline_z:.1f})."
                    ),
                    recommendation=(
                        "Investigate sudden traffic divergence on this service; enable 'enforce' mode "
                        "or set a strict per-service daily cap."
                    ),
                    estimated_waste_usd=round(cur_slice_count * est_typical_cost * 0.5, 5),
                )
            )

        # 6b. Per-Service Daily Budget Cap
        if service_cap is not None and service_cap > 0:
            if service_spend_so_far >= service_cap:
                findings.append(
                    Finding(
                        rule_id="service_budget_exceeded",
                        category="budget",
                        severity="critical",
                        title=f"Service '{caller}' budget exhausted (${service_spend_so_far:.3f} / ${service_cap:.2f})",
                        summary=(
                            f"Service '{caller}' spent ${service_spend_so_far:.4f} today, hitting its "
                            f"per-service quota of ${service_cap:.2f}/day."
                        ),
                        recommendation="Pause this service or raise its service quota in Top Callers.",
                        estimated_waste_usd=round(max(0.0, service_spend_so_far - service_cap), 4),
                    )
                )
                if protection_mode == "enforce" and not blocked:
                    blocked = True
                    block_reason = "service_budget_exceeded"
                    block_detail = f"Service '{caller}' exceeded its ${service_cap:.2f}/day quota."
                    retry_after = 300
            elif service_spend_so_far >= service_cap * 0.8:
                findings.append(
                    Finding(
                        rule_id="service_budget_warning",
                        category="budget",
                        severity="high",
                        title=f"Service '{caller}' nearing daily quota ({int((service_spend_so_far / service_cap) * 100)}%)",
                        summary=(
                            f"Service '{caller}' has consumed ${service_spend_so_far:.4f} of its "
                            f"${service_cap:.2f}/day limit."
                        ),
                        recommendation="Review recent prompt efficiency or throttle non-critical jobs.",
                    )
                )

        if daily_spend_so_far >= self.thresholds.daily_budget_usd:
            findings.append(
                Finding(
                    rule_id="daily_budget_exceeded",
                    category="budget",
                    severity="critical",
                    title=f"Daily budget cap reached (${daily_spend_so_far:.2f} / ${self.thresholds.daily_budget_usd:.2f})",
                    summary=(
                        f"Cumulative spend today (${daily_spend_so_far:.2f}) has exceeded the "
                        f"configured daily budget (${self.thresholds.daily_budget_usd:.2f})."
                    ),
                    recommendation="Raise daily budget or resolve the active cost spike before resuming traffic.",
                    estimated_waste_usd=round(max(0.0, daily_spend_so_far - self.thresholds.daily_budget_usd), 4),
                )
            )
            if protection_mode == "enforce" and not blocked:
                blocked = True
                block_reason = "daily_budget_exceeded"
                block_detail = (
                    f"Daily budget cap (${self.thresholds.daily_budget_usd:.2f}) reached."
                )
                retry_after = 300

        if loop_count >= self.thresholds.loop_repeat_threshold:
            efficiency_penalty += 30

        score = max(5, 100 - efficiency_penalty)

        return PreflightReport(
            fingerprint=fingerprint,
            system_hash=system_hash,
            caller=caller,
            environment=environment,
            provider=provider,
            normalized_path=norm_path,
            model=model,
            is_llm=is_llm,
            blocked=blocked,
            block_reason=block_reason,
            block_detail=block_detail,
            retry_after_seconds=retry_after,
            prompt_efficiency_score=score,
            estimated_input_tokens=input_tokens,
            estimated_typical_cost_usd=est_typical_cost,
            worst_case_cost_usd=worst_case_cost,
            projected_hourly_burn_usd=projected_hourly,
            projected_daily_burn_usd=projected_daily,
            loop_repeat_count=loop_count,
            caller_rpm=caller_rpm,
            baseline_z_score=baseline_z,
            baseline_mean_slice_calls=round(baseline_mean, 2),
            findings=findings,
        )

    def record_completion(
        self,
        *,
        caller: str,
        provider: str,
        normalized_path: str,
        status_code: int,
        cost_usd: float,
        now: float | None = None,
    ) -> tuple[float, float]:
        """Record actual spend and upstream error status; return updated (hourly, daily) burn."""
        ts = now if now is not None else time.time()
        with self._lock:
            today = self._current_day_utc(ts)
            if self._daily_spend_day != today:
                self._daily_spend_day = today
                self._daily_spend_usd = 0.0
                self._service_daily_spend.clear()
            self._daily_spend_usd += max(0.0, cost_usd)
            self._service_daily_spend[caller] += max(0.0, cost_usd)
            if cost_usd > 0:
                self._spend_events.append((ts, cost_usd))

            if status_code == 429 or status_code >= 500:
                ep_key = (caller, provider, normalized_path)
                err_bucket = self._error_hits[ep_key]
                self._prune_window(err_bucket, ts - self.thresholds.retry_storm_window_seconds)
                err_bucket.append(ts)

            _, projected_hourly, projected_daily = self._compute_burn_locked(ts)
            return projected_hourly, projected_daily
