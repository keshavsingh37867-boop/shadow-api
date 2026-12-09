"""Example startup client demonstrating 1-line Shadow API proxy integration.

Run Shadow API first in another terminal:
    python3 -m shadow_proxy --mode enforce

Then run:
    python3 examples/demo_app.py
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

PROXY_URL = os.environ.get("SHADOW_PROXY_URL", "http://127.0.0.1:8787")


_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def call_proxy(path: str, payload: dict, service: str) -> tuple[int, dict, dict[str, str]]:
    req = urllib.request.Request(
        f"{PROXY_URL}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-Shadow-Mode": "mock",
            "X-Shadow-Service": service,
            "X-Shadow-Env": "staging",
        },
        method="POST",
    )
    try:
        with _LOCAL_OPENER.open(req, timeout=10.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return resp.status, body, dict(resp.headers)
    except urllib.error.HTTPError as exc:
        try:
            body = json.loads(exc.read().decode("utf-8"))
        finally:
            exc.close()
        return exc.code, body, dict(exc.headers)


def main() -> int:
    print("1) Sending healthy gpt-4o-mini call...")
    status, _, hdrs = call_proxy(
        "/proxy/openai/v1/chat/completions",
        {
            "model": "gpt-4o-mini",
            "max_tokens": 120,
            "messages": [{"role": "user", "content": "Summarize order #4412 status."}],
        },
        service="support-triage",
    )
    print(
        f"   HTTP {status} | Cost=${hdrs.get('X-Shadow-Cost-Usd')} "
        f"| Cache={hdrs.get('X-Shadow-Cache', 'N/A')} | Score={hdrs.get('X-Shadow-Efficiency-Score')}"
    )

    print("\n2) Sending unoptimized oversized system prompt...")
    bloated_system = "Strict policy manual rule: verify every line carefully. " * 420
    status, _, hdrs = call_proxy(
        "/proxy/openai/v1/chat/completions",
        {
            "model": "gpt-4o",
            "messages": [
                {"role": "system", "content": bloated_system},
                {"role": "user", "content": "Can I get a refund?"},
            ],
        },
        service="refund-agent",
    )
    print(
        f"   HTTP {status} | Score={hdrs.get('X-Shadow-Efficiency-Score')} "
        f"| Opt={hdrs.get('X-Shadow-Optimized', 'none')} "
        f"| Warnings={hdrs.get('X-Shadow-Warning')}"
    )

    print("\n3) Simulating rogue infinite loop on trivial gpt-4o call (8 iterations)...")
    for i in range(1, 9):
        status, body, hdrs = call_proxy(
            "/proxy/openai/v1/chat/completions",
            {
                "model": "gpt-4o",
                "max_tokens": 200,
                "request_id": f"buggy-loop-{i}",
                "messages": [{"role": "user", "content": "Sync customer insights for acme-corp"}],
            },
            service="buggy-cron-worker",
        )
        if status == 429:
            reason = body.get("error", {}).get("reason")
            avoided = body.get("error", {}).get("avoided_usd")
            print(f"   Iter {i}: BLOCKED by Shadow API (HTTP 429, reason={reason}, avoided=${avoided})")
        else:
            print(
                f"   Iter {i}: HTTP {status} | Cache={hdrs.get('X-Shadow-Cache', 'MISS')} "
                f"| Cost=${hdrs.get('X-Shadow-Cost-Usd')} | Saved=${hdrs.get('X-Shadow-Saved-Usd', '0')} "
                f"| Opt={hdrs.get('X-Shadow-Optimized', 'none')}"
            )

    print(f"\nOpen live dashboard at: {PROXY_URL}/dashboard")
    return 0


if __name__ == "__main__":
    sys.exit(main())
