"""Unit and E2E tests for v3 Smart Brain: Z-score baseline, semantic cache, per-service budgets, and PII guard."""

import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from shadow_proxy.config import DetectionThresholds, ProxyConfig
from shadow_proxy.detector import AnomalyDetector
from shadow_proxy.optimizer import (
    CachedResponse,
    ResponseCache,
    build_semantic_signature,
    extract_prompt_text,
)
from shadow_proxy.pricing import analyze_llm_request_tokens
from shadow_proxy.privacy import inspect_payload_privacy
from shadow_proxy.proxy_server import ShadowProxyRuntime
from shadow_proxy.simulator import run_scenario


class TestV3SmartBrain(unittest.TestCase):
    def test_privacy_scanner_and_luhn_check_and_redaction(self) -> None:
        body = {
            "model": "gpt-4o-mini",
            "messages": [
                {
                    "role": "user",
                    "content": (
                        "Order id 1234567890123456 failed for alice@acme.io using card "
                        "4111 1111 1111 1111, key AKIAIOSFODNN7EXAMPLE and sk-proj-secret1234567890abcd"
                    ),
                }
            ],
        }
        res = inspect_payload_privacy(body, mode="redact")
        self.assertTrue(res.has_leaks)
        self.assertTrue(res.redacted)
        self.assertEqual(res.max_severity, "critical")
        labels = set(res.summary_labels())
        self.assertIn("aws_access_key", labels)
        self.assertIn("api_secret_key", labels)
        self.assertIn("credit_card", labels)
        self.assertIn("email", labels)
        scrubbed_text = res.scrubbed_body["messages"][0]["content"]
        # Random non-Luhn order ID must stay intact while real Luhn card & keys are scrubbed
        self.assertIn("1234567890123456", scrubbed_text)
        self.assertNotIn("4111 1111 1111 1111", scrubbed_text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", scrubbed_text)
        self.assertIn("[REDACTED_CARD]", scrubbed_text)
        self.assertIn("[REDACTED_AWS_KEY]", scrubbed_text)

    def test_semantic_near_duplicate_cache_and_numeric_entity_guard(self) -> None:
        cache = ResponseCache(max_entries=32)
        p1 = {"model": "gpt-4o", "messages": [{"role": "user", "content": "Summarize Q4 enterprise customer churn drivers and top retention actions."}]}
        p2 = {"model": "gpt-4o", "messages": [{"role": "user", "content": "Please give me a summary of Q4 enterprise customer churn drivers and top retention actions."}]}
        p3_diff_id = {"model": "gpt-4o", "messages": [{"role": "user", "content": "Summarize Q4 enterprise customer churn drivers for account 402."}]}

        scope = "svc|openai|/v1/chat/completions|gpt-4o"
        v1, n1 = build_semantic_signature(extract_prompt_text(p1))
        cache.put(
            CachedResponse(
                cache_key="k1",
                status_code=200,
                headers=[],
                body_bytes=b'{"ok":1}',
                model="gpt-4o",
                input_tokens=20,
                output_tokens=20,
                baseline_cost_usd=0.002,
                created_at=1000.0,
                expires_at=1300.0,
                semantic_scope=scope,
                semantic_vec=v1,
                semantic_nums=n1,
            )
        )

        v2, n2 = build_semantic_signature(extract_prompt_text(p2))
        hit, match_type, sim = cache.lookup(
            "k2",
            semantic_enabled=True,
            semantic_scope=scope,
            semantic_vec=v2,
            semantic_nums=n2,
            similarity_threshold=0.80,
            now=1005.0,
        )
        self.assertIsNotNone(hit)
        self.assertEqual(match_type, "semantic")
        self.assertGreaterEqual(sim, 0.80)

        # Different numeric entity (402 vs none) must NOT hit semantic cache
        v3, n3 = build_semantic_signature(extract_prompt_text(p3_diff_id))
        miss, m_type, _ = cache.lookup(
            "k3",
            semantic_enabled=True,
            semantic_scope=scope,
            semantic_vec=v3,
            semantic_nums=n3,
            similarity_threshold=0.80,
            now=1006.0,
        )
        self.assertIsNone(miss)
        self.assertEqual(m_type, "miss")

    def test_adaptive_baseline_zscore_surge_and_per_service_budget(self) -> None:
        thresholds = DetectionThresholds(
            baseline_slice_seconds=10,
            baseline_min_slices=4,
            baseline_zscore_threshold=3.0,
            baseline_min_calls_in_slice=5,
            velocity_call_threshold=50,
            loop_repeat_threshold=50,
        )
        detector = AnomalyDetector(thresholds)
        detector.set_service_budget("quiet-svc", 0.05)

        # Calm baseline: 1 call per 10s slice for 5 slices
        base_ts = 1_700_000_000.0
        for s in range(5):
            body = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"calm msg {s}"}]}
            tok = analyze_llm_request_tokens("openai", "/v1/chat/completions", body)
            rep = detector.inspect_request(
                caller="quiet-svc",
                environment="prod",
                provider="openai",
                path="/v1/chat/completions",
                body_json=body,
                raw_body=json.dumps(body).encode("utf-8"),
                token_analysis=tok,
                protection_mode="enforce",
                now=base_ts + s * 10.0,
            )
            self.assertNotIn("baseline_spike", {f.rule_id for f in rep.findings})

        # Burst 6 distinct calls in slice 5 -> Z-score triggers baseline_spike!
        last_rep = None
        for idx in range(6):
            body = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"burst item {idx}"}]}
            tok = analyze_llm_request_tokens("openai", "/v1/chat/completions", body)
            last_rep = detector.inspect_request(
                caller="quiet-svc",
                environment="prod",
                provider="openai",
                path="/v1/chat/completions",
                body_json=body,
                raw_body=json.dumps(body).encode("utf-8"),
                token_analysis=tok,
                protection_mode="enforce",
                now=base_ts + 50.0 + idx * 0.2,
            )
        assert last_rep is not None
        self.assertGreaterEqual(last_rep.baseline_z_score, 3.0)
        self.assertIn("baseline_spike", {f.rule_id for f in last_rep.findings})

        # Exceed quiet-svc's $0.05 per-service quota without touching healthy-svc
        detector.record_completion(
            caller="quiet-svc",
            provider="openai",
            normalized_path="/v1/chat/completions",
            status_code=200,
            cost_usd=0.06,
            now=base_ts + 55.0,
        )
        body_ok = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "one more"}]}
        tok_ok = analyze_llm_request_tokens("openai", "/v1/chat/completions", body_ok)
        rep_svc = detector.inspect_request(
            caller="quiet-svc",
            environment="prod",
            provider="openai",
            path="/v1/chat/completions",
            body_json=body_ok,
            raw_body=json.dumps(body_ok).encode("utf-8"),
            token_analysis=tok_ok,
            protection_mode="enforce",
            now=base_ts + 56.0,
        )
        self.assertTrue(rep_svc.blocked)
        self.assertEqual(rep_svc.block_reason, "service_budget_exceeded")

        rep_other = detector.inspect_request(
            caller="healthy-svc",
            environment="prod",
            provider="openai",
            path="/v1/chat/completions",
            body_json=body_ok,
            raw_body=json.dumps(body_ok).encode("utf-8"),
            token_analysis=tok_ok,
            protection_mode="enforce",
            now=base_ts + 56.0,
        )
        self.assertFalse(rep_other.blocked)

    def test_e2e_v3_semantic_cache_pii_redaction_and_service_budget_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = ProxyConfig(
                host="127.0.0.1",
                port=0,
                mock_port=0,
                start_mock_upstream=True,
                default_mock_mode=True,
                db_path=str(Path(tmp) / "v3.db"),
                mode="enforce",
                semantic_similarity_threshold=0.78,
            )
            runtime = ShadowProxyRuntime(cfg)
            port, _ = runtime.start()
            base = f"http://127.0.0.1:{port}"
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                def req(path: str, method: str = "GET", payload: dict | None = None, headers: dict | None = None):
                    data = json.dumps(payload).encode("utf-8") if payload is not None else None
                    hdrs = dict(headers or {})
                    if data is not None:
                        hdrs["Content-Type"] = "application/json"
                    r = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method=method)
                    try:
                        with opener.open(r, timeout=10.0) as resp:
                            return resp.status, resp.read(), dict(resp.headers)
                    except urllib.error.HTTPError as exc:
                        b = exc.read()
                        exc.close()
                        return exc.code, b, dict(exc.headers)

                # Semantic cache demo hits paraphrased prompts
                sem_res = run_scenario(base, "semantic_cache_demo")
                self.assertEqual(sem_res["requests_sent"], 4)
                _, ov_raw, _ = req("/api/overview")
                ov = json.loads(ov_raw.decode("utf-8"))
                self.assertGreaterEqual(ov["semantic_cache_hits"], 1)

                # PII leak demo redacts outbound secrets and emits privacy header
                pii_s, _, pii_hdrs = req(
                    "/proxy/openai/v1/chat/completions",
                    method="POST",
                    payload={
                        "model": "gpt-4o-mini",
                        "max_tokens": 100,
                        "messages": [{"role": "user", "content": "Key AKIAIOSFODNN7EXAMPLE email bob@test.io"}],
                    },
                    headers={"X-Shadow-Service": "support-dbg"},
                )
                self.assertEqual(pii_s, 200)
                self.assertIn("redacted", pii_hdrs.get("X-Shadow-Privacy", ""))

                _, calls_raw, _ = req("/api/calls?limit=5")
                calls = json.loads(calls_raw.decode("utf-8"))["calls"]
                self.assertTrue(calls[0]["privacy_redacted"])
                self.assertNotIn("AKIAIOSFODNN7EXAMPLE", calls[0]["prompt_preview"])

                # Set tiny per-service budget and verify enforce blocks next call
                bs, _, _ = req(
                    "/api/services/budget",
                    method="POST",
                    payload={"caller": "capped-svc", "daily_budget_usd": 0.00001},
                )
                self.assertEqual(bs, 200)
                # First call spends > $0.00001
                c1, _, _ = req(
                    "/proxy/openai/v1/chat/completions",
                    method="POST",
                    payload={"model": "gpt-4o", "max_tokens": 200, "messages": [{"role": "user", "content": "Explain cloud FinOps architecture in detail."}]},
                    headers={"X-Shadow-Service": "capped-svc"},
                )
                self.assertEqual(c1, 200)
                c2, c2_raw, _ = req(
                    "/proxy/openai/v1/chat/completions",
                    method="POST",
                    payload={"model": "gpt-4o", "max_tokens": 200, "messages": [{"role": "user", "content": "Second distinct query for capped service."}]},
                    headers={"X-Shadow-Service": "capped-svc"},
                )
                self.assertEqual(c2, 429)
                self.assertEqual(json.loads(c2_raw.decode("utf-8"))["error"]["reason"], "service_budget_exceeded")
            finally:
                runtime.stop()


if __name__ == "__main__":
    unittest.main()
