"""Built-in demo traffic & anomaly simulator for testing Shadow API without real API keys."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any


SCENARIOS: dict[str, dict[str, str]] = {
    "healthy_traffic": {
        "name": "Healthy Startup Traffic",
        "description": "Balanced mix of gpt-4o-mini, gemini-2.5-flash, and cached Stripe checks.",
    },
    "rogue_loop": {
        "name": "Rogue While-Loop Bug",
        "description": "Simulates a buggy frontend useEffect / retry loop firing 8 identical gpt-4o calls in 2s.",
    },
    "prompt_bloat": {
        "name": "Unoptimized Mega-Prompt + History",
        "description": "Simulates a 3,200-token uncached system prompt + 18-turn unbounded chat history.",
    },
    "model_overprovisioning": {
        "name": "Flagship Model Over-Provisioning",
        "description": "Simulates calling claude-3-7-sonnet / gpt-4o for trivial 20-token yes/no tagging.",
    },
    "retry_storm": {
        "name": "429/500 Retry Storm",
        "description": "Simulates an aggressive worker hammering upstream without exponential backoff.",
    },
    "cloud_api_burst": {
        "name": "Uncached Cloud API Burst",
        "description": "Simulates duplicate Google Maps Places ($0.032/call) + Stripe Identity lookups.",
    },
    "auto_savings_showcase": {
        "name": "Active Savings Showcase",
        "description": "Sends trivial gpt-4o/Claude prompts + repeat lookups to showcase auto-downgrade & cache savings.",
    },
    "semantic_cache_demo": {
        "name": "Semantic Near-Duplicate Cache",
        "description": "Sends paraphrased prompts (zero-cost semantic hit) plus a distinct numeric ID prompt (safe miss).",
    },
    "pii_leak_demo": {
        "name": "PII & Secret Leak Guard",
        "description": "Sends AWS key, API token, credit card, and email in a prompt to trigger leak alerting & outbound redaction.",
    },
    "baseline_surge_demo": {
        "name": "Adaptive Baseline Z-Score Surge",
        "description": "Contrasts 7 rapid distinct calls against a learned 1-call/slice service baseline to trigger Z-score spike alert.",
    },
}


_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _post_proxy(
    proxy_base_url: str,
    path: str,
    payload: dict[str, Any] | None,
    headers: dict[str, str],
    method: str = "POST",
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"X-Shadow-Mode": "mock", **headers}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        f"{proxy_base_url}{path}", data=data, headers=req_headers, method=method
    )
    try:
        with _LOCAL_OPENER.open(req, timeout=10.0) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            return int(resp.status), json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", errors="ignore")
        finally:
            exc.close()
        try:
            parsed = json.loads(raw) if raw else {}
        except Exception:  # noqa: BLE001
            parsed = {"raw": raw}
        return int(exc.code), parsed


def run_scenario(proxy_base_url: str, scenario_id: str) -> dict[str, Any]:
    """Execute a named traffic simulation scenario synchronously against the proxy."""
    if scenario_id not in SCENARIOS:
        raise ValueError(f"Unknown scenario '{scenario_id}'")

    outcomes: list[dict[str, Any]] = []

    if scenario_id == "healthy_traffic":
        calls = [
            (
                "/proxy/openai/v1/chat/completions",
                {"X-Shadow-Service": "onboarding-bot", "X-Shadow-Env": "prod"},
                {
                    "model": "gpt-4o-mini",
                    "max_tokens": 180,
                    "messages": [
                        {"role": "system", "content": "Summarize user feedback in 2 bullet points."},
                        {"role": "user", "content": "Checkout felt fast, dark mode is great!"},
                    ],
                },
            ),
            (
                "/proxy/gemini/v1beta/models/gemini-2.5-flash:generateContent",
                {"X-Shadow-Service": "doc-tagger", "X-Shadow-Env": "prod"},
                {
                    "contents": [{"parts": [{"text": "Tag invoice #8821 into category: SaaS or Hardware."}]}],
                    "generationConfig": {"maxOutputTokens": 60},
                },
            ),
            (
                "/proxy/stripe/v1/customers",
                {"X-Shadow-Service": "billing-sync", "X-Shadow-Env": "prod"},
                {"customer": "cus_demo_991"},
            ),
        ]
        for path, hdrs, body in calls:
            code, resp = _post_proxy(proxy_base_url, path, body, hdrs)
            outcomes.append({"path": path, "status": code, "blocked": code == 429})
            time.sleep(0.08)

    elif scenario_id == "rogue_loop":
        loop_payload = {
            "model": "gpt-4o",
            "max_tokens": 350,
            "messages": [
                {"role": "system", "content": "Generate a weekly executive KPI summary."},
                {"role": "user", "content": "Summarize metrics for org_id=acme_42."},
            ],
        }
        for i in range(8):
            body = dict(loop_payload)
            # Even if buggy code stamps a fresh request_id each iteration, Shadow detects the loop!
            body["request_id"] = f"loop-iter-{i}"
            code, _ = _post_proxy(
                proxy_base_url,
                "/proxy/openai/v1/chat/completions",
                body,
                {"X-Shadow-Service": "react-dashboard-useEffect", "X-Shadow-Env": "prod"},
            )
            outcomes.append({"iteration": i + 1, "status": code, "blocked": code == 429})
            time.sleep(0.06)

    elif scenario_id == "prompt_bloat":
        huge_policy = (
            "COMPANY KNOWLEDGE BASE & STRICT COMPLIANCE INSTRUCTIONS: "
            + "Always verify policy clauses, refund windows, SLA tiers, and regional tax rules. " * 210
        )
        history_msgs = []
        for turn in range(16):
            role = "user" if turn % 2 == 0 else "assistant"
            history_msgs.append(
                {
                    "role": role,
                    "content": (
                        f"Turn {turn + 1}: Here is the full multi-paragraph customer transcript and "
                        "diagnostic payload that was never trimmed or summarized. " * 14
                    ),
                }
            )
        history_msgs.append({"role": "user", "content": "What should I reply next?"})

        bloat_payload = {
            "model": "gpt-4o",
            "messages": [{"role": "system", "content": huge_policy}, *history_msgs],
        }
        for _ in range(2):
            code, _ = _post_proxy(
                proxy_base_url,
                "/proxy/openai/v1/chat/completions",
                bloat_payload,
                {"X-Shadow-Service": "support-copilot", "X-Shadow-Env": "prod"},
            )
            outcomes.append({"status": code, "blocked": code == 429})
            time.sleep(0.1)

    elif scenario_id == "model_overprovisioning":
        for idx, (path, model) in enumerate(
            [
                ("/proxy/openai/v1/chat/completions", "gpt-4o"),
                ("/proxy/anthropic/v1/messages", "claude-3-7-sonnet"),
                ("/proxy/openai/v1/chat/completions", "o1"),
            ]
        ):
            payload = {
                "model": model,
                "max_tokens": 20,
                "messages": [{"role": "user", "content": f"Reply YES or NO: is ticket #{idx + 101} urgent?"}],
            }
            code, _ = _post_proxy(
                proxy_base_url,
                path,
                payload,
                {"X-Shadow-Service": "ticket-classifier", "X-Shadow-Env": "prod"},
            )
            outcomes.append({"model": model, "status": code})
            time.sleep(0.08)

    elif scenario_id == "retry_storm":
        for i in range(6):
            code, _ = _post_proxy(
                proxy_base_url,
                "/proxy/openai/v1/chat/completions",
                {
                    "model": "gpt-4o-mini",
                    "max_tokens": 120,
                    "messages": [{"role": "user", "content": f"Batch item #{i}: extract invoice total"}],
                },
                {
                    "X-Shadow-Service": "invoice-worker",
                    "X-Shadow-Env": "prod",
                    "X-Mock-Status": "429",
                },
            )
            outcomes.append({"attempt": i + 1, "status": code, "blocked_by_proxy": code == 429 and i >= 4})
            time.sleep(0.05)

    elif scenario_id == "cloud_api_burst":
        for i in range(6):
            code, _ = _post_proxy(
                proxy_base_url,
                "/proxy/maps/maps/api/place/textsearch/json?query=coffee+near+startup+hq",
                None,
                {"X-Shadow-Service": "store-locator", "X-Shadow-Env": "prod"},
                method="GET",
            )
            outcomes.append({"call": i + 1, "status": code, "blocked": code == 429})
            time.sleep(0.05)

    elif scenario_id == "auto_savings_showcase":
        for i in range(4):
            code, _ = _post_proxy(
                proxy_base_url,
                "/proxy/openai/v1/chat/completions",
                {
                    "model": "gpt-4o",
                    "max_tokens": 32,
                    "messages": [{"role": "user", "content": f"Return JSON sentiment for review #{i % 2}"}],
                },
                {"X-Shadow-Service": "review-tagger", "X-Shadow-Env": "prod"},
            )
            outcomes.append({"call": i + 1, "status": code, "blocked": code == 429})
            time.sleep(0.05)

    elif scenario_id == "semantic_cache_demo":
        prompts = [
            "Summarize Q4 enterprise customer churn drivers and top retention actions.",
            "Please give me a summary of Q4 enterprise customer churn drivers and top retention actions.",
            "Summarize enterprise customer churn drivers in Q4 and top retention actions.",
            "Summarize Q4 enterprise customer churn drivers for account 402.",
        ]
        for idx, text in enumerate(prompts):
            code, _ = _post_proxy(
                proxy_base_url,
                "/proxy/openai/v1/chat/completions",
                {
                    "model": "gpt-4o",
                    "max_tokens": 220,
                    "messages": [{"role": "user", "content": text}],
                },
                {"X-Shadow-Service": "doc-summarizer", "X-Shadow-Env": "prod"},
            )
            outcomes.append({"prompt_idx": idx + 1, "status": code})
            time.sleep(0.06)

    elif scenario_id == "pii_leak_demo":
        fake_card = "4111 1111 1111 1111"
        code, _ = _post_proxy(
            proxy_base_url,
            "/proxy/openai/v1/chat/completions",
            {
                "model": "gpt-4o-mini",
                "max_tokens": 120,
                "messages": [
                    {
                        "role": "user",
                        "content": (
                            f"Debug billing error for alice@acme.io using card {fake_card}, "
                            "AWS key AKIAIOSFODNN7EXAMPLE and token sk-proj-demo1234567890abcdef"
                        ),
                    }
                ],
            },
            {"X-Shadow-Service": "support-debugger", "X-Shadow-Env": "prod"},
        )
        outcomes.append({"status": code})

    elif scenario_id == "baseline_surge_demo":
        for i in range(7):
            code, _ = _post_proxy(
                proxy_base_url,
                "/proxy/openai/v1/chat/completions",
                {
                    "model": "gpt-4o-mini",
                    "max_tokens": 80,
                    "messages": [{"role": "user", "content": f"Draft unique newsletter blurb #{i + 500} for cohort {i}"}],
                },
                {"X-Shadow-Service": "newsletter-worker", "X-Shadow-Env": "prod"},
            )
            outcomes.append({"call": i + 1, "status": code})
            time.sleep(0.04)

    return {
        "scenario": scenario_id,
        "name": SCENARIOS[scenario_id]["name"],
        "requests_sent": len(outcomes),
        "blocked_count": sum(1 for o in outcomes if o.get("blocked") or o.get("blocked_by_proxy")),
        "outcomes": outcomes,
    }


def start_scenario_async(
    proxy_base_url: str, scenario_id: str, on_done: Any = None
) -> threading.Thread:
    """Run a scenario on a background daemon thread so UI requests return promptly."""
    def _runner() -> None:
        result = run_scenario(proxy_base_url, scenario_id)
        if on_done is not None:
            on_done(result)

    t = threading.Thread(target=_runner, name=f"shadow-sim-{scenario_id}", daemon=True)
    t.start()
    return t
