"""Tests for Active Savings Engine (ResponseCache, Auto-Downgrade, Sandbox, Migration, Kill Switch)."""

import json
import sqlite3
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from shadow_proxy.config import ProxyConfig
from shadow_proxy.detector import AnomalyDetector
from shadow_proxy.optimizer import (
    CachedResponse,
    ResponseCache,
    build_optimization_plan,
    preview_prompt_optimization,
)
from shadow_proxy.pricing import analyze_llm_request_tokens
from shadow_proxy.proxy_server import ShadowProxyRuntime
from shadow_proxy.storage import TelemetryStore


class TestOptimizerAndV2(unittest.TestCase):
    def test_response_cache_ttl_lru_and_cacheability(self) -> None:
        cache = ResponseCache(max_entries=2)
        self.assertTrue(
            ResponseCache.is_cacheable(
                method="POST",
                provider="openai",
                is_llm=True,
                body_json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
                req_headers={},
            )
        )
        self.assertFalse(
            ResponseCache.is_cacheable(
                method="POST",
                provider="openai",
                is_llm=True,
                body_json={"model": "gpt-4o", "temperature": 0.9, "messages": []},
                req_headers={},
            )
        )
        self.assertFalse(
            ResponseCache.is_cacheable(
                method="GET",
                provider="maps",
                is_llm=False,
                body_json=None,
                req_headers={"X-Shadow-Cache": "bypass"},
            )
        )

        now = 1000.0
        for idx in range(3):
            cache.put(
                CachedResponse(
                    cache_key=f"k{idx}",
                    status_code=200,
                    headers=[],
                    body_bytes=b"{}",
                    model="gpt-4o-mini",
                    input_tokens=10,
                    output_tokens=10,
                    baseline_cost_usd=0.001,
                    created_at=now,
                    expires_at=now + 60.0,
                )
            )
        # k0 was LRU evicted
        self.assertIsNone(cache.get("k0", now=now + 1))
        self.assertIsNotNone(cache.get("k2", now=now + 1))
        # Expired after TTL
        self.assertIsNone(cache.get("k2", now=now + 61))

    def test_optimization_plan_and_audit_mode_noop(self) -> None:
        cfg = ProxyConfig(mode="alert", auto_downgrade_enabled=True, auto_cap_tokens_enabled=True)
        detector = AnomalyDetector(cfg.thresholds)
        body = {"model": "gpt-4o", "messages": [{"role": "user", "content": "Classify YES/NO"}]}
        raw = json.dumps(body).encode("utf-8")
        tok = analyze_llm_request_tokens("openai", "/v1/chat/completions", body)
        report = detector.inspect_request(
            caller="tagger",
            environment="prod",
            provider="openai",
            path="/v1/chat/completions",
            body_json=body,
            raw_body=raw,
            token_analysis=tok,
            protection_mode="alert",
        )
        plan = build_optimization_plan(
            provider="openai",
            path="/v1/chat/completions",
            body_json=body,
            raw_body=raw,
            token_analysis=tok,
            report=report,
            config=cfg,
        )
        self.assertEqual(plan.original_model, "gpt-4o")
        self.assertEqual(plan.executed_model, "gpt-4o-mini")
        self.assertIn("model_downgrade:gpt-4o->gpt-4o-mini", plan.optimizations_applied)
        self.assertEqual(plan.modified_body["max_tokens"], cfg.default_safe_max_tokens)

        # Read-only audit mode must not mutate
        cfg.mode = "audit"
        audit_plan = build_optimization_plan(
            provider="openai",
            path="/v1/chat/completions",
            body_json=body,
            raw_body=raw,
            token_analysis=tok,
            report=report,
            config=cfg,
        )
        self.assertEqual(audit_plan.executed_model, "gpt-4o")
        self.assertEqual(audit_plan.optimizations_applied, [])

    def test_sqlite_v1_schema_forward_migration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_file = str(Path(tmp) / "legacy_v1.db")
            conn = sqlite3.connect(db_file)
            conn.execute(
                """
                CREATE TABLE api_calls (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    day_utc TEXT NOT NULL,
                    caller TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    normalized_path TEXT NOT NULL,
                    model TEXT,
                    is_llm INTEGER NOT NULL,
                    status_code INTEGER NOT NULL,
                    latency_ms REAL NOT NULL,
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    cached_tokens INTEGER NOT NULL DEFAULT 0,
                    system_tokens INTEGER NOT NULL DEFAULT 0,
                    history_tokens INTEGER NOT NULL DEFAULT 0,
                    tools_tokens INTEGER NOT NULL DEFAULT 0,
                    cost_usd REAL NOT NULL DEFAULT 0.0,
                    estimated_waste_usd REAL NOT NULL DEFAULT 0.0,
                    efficiency_score INTEGER NOT NULL DEFAULT 100,
                    blocked INTEGER NOT NULL DEFAULT 0,
                    block_reason TEXT,
                    fingerprint TEXT NOT NULL,
                    max_severity TEXT NOT NULL DEFAULT 'none',
                    findings_json TEXT NOT NULL DEFAULT '[]',
                    prompt_preview TEXT NOT NULL DEFAULT '',
                    headers_json TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            conn.commit()
            conn.close()

            store = TelemetryStore(db_file)
            try:
                summary = store.get_dashboard_summary()
                self.assertEqual(summary["total_calls"], 0)
                self.assertEqual(summary["total_saved_usd"], 0.0)
            finally:
                store.close()

    def test_sandbox_preview_calculations(self) -> None:
        cfg = ProxyConfig()
        res = preview_prompt_optimization(
            provider="openai",
            model="gpt-4o",
            system_prompt="Policy clause " * 600,
            user_prompt="Summarize next step.",
            history_turns=16,
            max_tokens=None,
            monthly_calls=20000,
            config=cfg,
        )
        self.assertGreater(res["monthly_savings_usd"], 0)
        self.assertGreater(res["savings_pct"], 20)
        self.assertLess(res["after"]["input_tokens"], res["before"]["input_tokens"])

    def test_e2e_active_savings_cache_kill_switch_and_csv_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = ProxyConfig(
                host="127.0.0.1",
                port=0,
                mock_port=0,
                start_mock_upstream=True,
                default_mock_mode=True,
                db_path=str(Path(tmp) / "v2.db"),
                mode="alert",
            )
            runtime = ShadowProxyRuntime(cfg)
            port, _ = runtime.start()
            base = f"http://127.0.0.1:{port}"
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                def call(path: str, method: str = "GET", payload: dict | None = None, headers: dict | None = None):
                    data = json.dumps(payload).encode("utf-8") if payload is not None else None
                    hdrs = dict(headers or {})
                    if data is not None:
                        hdrs["Content-Type"] = "application/json"
                    req = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method=method)
                    try:
                        with opener.open(req, timeout=10.0) as resp:
                            return resp.status, resp.read(), dict(resp.headers)
                    except urllib.error.HTTPError as exc:
                        body = exc.read()
                        exc.close()
                        return exc.code, body, dict(exc.headers)

                payload = {
                    "model": "gpt-4o",
                    "max_tokens": 30,
                    "messages": [{"role": "user", "content": "Tag order #501"}],
                }
                # 1st call: auto-downgrades gpt-4o -> gpt-4o-mini & caches response
                s1, _, h1 = call(
                    "/proxy/openai/v1/chat/completions",
                    method="POST",
                    payload=payload,
                    headers={"X-Shadow-Service": "=cmd_formula_test"},
                )
                self.assertEqual(s1, 200)
                self.assertEqual(h1.get("X-Shadow-Executed-Model"), "gpt-4o-mini")
                self.assertEqual(h1.get("X-Shadow-Cache"), "MISS")
                self.assertGreater(float(h1.get("X-Shadow-Saved-Usd", "0")), 0)

                # 2nd identical call: instant cache hit ($0.00 upstream)
                s2, _, h2 = call(
                    "/proxy/openai/v1/chat/completions",
                    method="POST",
                    payload=payload,
                    headers={"X-Shadow-Service": "=cmd_formula_test"},
                )
                self.assertEqual(s2, 200)
                self.assertEqual(h2.get("X-Shadow-Cache"), "HIT")
                self.assertEqual(float(h2.get("X-Shadow-Cost-Usd", "1")), 0.0)
                self.assertGreater(float(h2.get("X-Shadow-Saved-Usd", "0")), 0)

                # Overview reports savings and cache hits
                _, ov_raw, _ = call("/api/overview")
                ov = json.loads(ov_raw.decode("utf-8"))
                self.assertEqual(ov["cache_hits"], 1)
                self.assertGreater(ov["total_saved_usd"], 0)

                # CSV export neutralizes leading '=' formula prefix
                csv_s, csv_raw, _ = call("/api/export/calls.csv")
                self.assertEqual(csv_s, 200)
                self.assertIn("'=cmd_formula_test", csv_raw.decode("utf-8"))

                # Sandbox & test webhook endpoints
                sb_s, sb_raw, _ = call(
                    "/api/optimize/preview",
                    method="POST",
                    payload={"provider": "openai", "model": "gpt-4o", "user_prompt": "Hi", "monthly_calls": 10000},
                )
                self.assertEqual(sb_s, 200)
                self.assertGreater(json.loads(sb_raw.decode("utf-8"))["savings_pct"], 0)

                wh_s, _, _ = call("/api/webhooks/test", method="POST", payload={})
                self.assertEqual(wh_s, 202)

                # Emergency Kill Switch blocks traffic immediately
                call("/api/config", method="POST", payload={"emergency_kill_switch": True})
                ks_s, ks_raw, _ = call(
                    "/proxy/openai/v1/chat/completions",
                    method="POST",
                    payload=payload,
                    headers={"X-Shadow-Service": "other-svc"},
                )
                self.assertEqual(ks_s, 429)
                self.assertEqual(json.loads(ks_raw.decode("utf-8"))["error"]["reason"], "kill_switch")
            finally:
                runtime.stop()


if __name__ == "__main__":
    unittest.main()
