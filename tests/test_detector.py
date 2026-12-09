"""Unit tests for rogue loop, retry storm, prompt bloat, and budget detection."""

import json
import unittest

from shadow_proxy.config import DetectionThresholds
from shadow_proxy.detector import AnomalyDetector
from shadow_proxy.pricing import analyze_llm_request_tokens


class TestAnomalyDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.thresholds = DetectionThresholds(
            loop_window_seconds=15,
            loop_repeat_threshold=4,
            retry_storm_window_seconds=30,
            retry_storm_threshold=3,
            system_prompt_bloat_tokens=500,
            history_turn_threshold=6,
            history_token_threshold=400,
            daily_budget_usd=10.0,
        )
        self.detector = AnomalyDetector(self.thresholds)

    def test_rogue_loop_ignores_volatile_request_id_and_blocks_in_enforce(self) -> None:
        base_ts = 1_700_000_000.0
        reports = []
        for i in range(5):
            body = {
                "model": "gpt-4o",
                "max_tokens": 150,
                "request_id": f"req-{i}",
                "timestamp": base_ts + i,
                "messages": [{"role": "user", "content": "Run weekly summary"}],
            }
            raw = json.dumps(body).encode("utf-8")
            tok = analyze_llm_request_tokens("openai", "/v1/chat/completions", body)
            rep = self.detector.inspect_request(
                caller="useEffect-bug",
                environment="prod",
                provider="openai",
                path="/v1/chat/completions",
                body_json=body,
                raw_body=raw,
                token_analysis=tok,
                protection_mode="enforce",
                now=base_ts + i * 0.5,
            )
            reports.append(rep)

        self.assertFalse(reports[0].blocked)
        self.assertFalse(reports[2].blocked)
        self.assertTrue(reports[3].blocked)
        self.assertEqual(reports[3].block_reason, "rogue_loop")
        self.assertIn("rogue_loop", [f.rule_id for f in reports[3].findings])

    def test_prompt_bloat_and_history_and_caching_suppression(self) -> None:
        huge_sys = "Compliance rule: verify every field carefully. " * 130
        history = [
            {"role": "user" if i % 2 == 0 else "assistant", "content": "Verbose history text " * 15}
            for i in range(8)
        ]
        body = {
            "model": "gpt-4o",
            "messages": [{"role": "system", "content": huge_sys}, *history, {"role": "user", "content": "Help"}],
        }
        tok = analyze_llm_request_tokens("openai", "/v1/chat/completions", body)
        rep = self.detector.inspect_request(
            caller="copilot",
            environment="prod",
            provider="openai",
            path="/v1/chat/completions",
            body_json=body,
            raw_body=json.dumps(body).encode("utf-8"),
            token_analysis=tok,
            protection_mode="alert",
        )
        rule_ids = {f.rule_id for f in rep.findings}
        self.assertIn("system_prompt_bloat", rule_ids)
        self.assertIn("unbounded_context_history", rule_ids)
        self.assertIn("unbounded_max_tokens", rule_ids)
        self.assertLess(rep.prompt_efficiency_score, 70)

        # Now verify Anthropic cache_control suppresses system_prompt_bloat
        cached_body = {
            "model": "claude-3-7-sonnet",
            "max_tokens": 300,
            "system": [{"type": "text", "text": huge_sys, "cache_control": {"type": "ephemeral"}}],
            "messages": [{"role": "user", "content": "Help"}],
        }
        tok2 = analyze_llm_request_tokens("anthropic", "/v1/messages", cached_body)
        rep2 = self.detector.inspect_request(
            caller="copilot-cached",
            environment="prod",
            provider="anthropic",
            path="/v1/messages",
            body_json=cached_body,
            raw_body=json.dumps(cached_body).encode("utf-8"),
            token_analysis=tok2,
            protection_mode="alert",
        )
        self.assertNotIn("system_prompt_bloat", {f.rule_id for f in rep2.findings})

    def test_model_overprovisioning_flagged(self) -> None:
        body = {
            "model": "gpt-4o",
            "max_tokens": 20,
            "messages": [{"role": "user", "content": "Is 'crash' urgent? Reply YES or NO."}],
        }
        tok = analyze_llm_request_tokens("openai", "/v1/chat/completions", body)
        rep = self.detector.inspect_request(
            caller="classifier",
            environment="prod",
            provider="openai",
            path="/v1/chat/completions",
            body_json=body,
            raw_body=json.dumps(body).encode("utf-8"),
            token_analysis=tok,
            protection_mode="alert",
        )
        self.assertIn("model_overprovisioning", {f.rule_id for f in rep.findings})

    def test_retry_storm_and_daily_budget_circuit_breaker(self) -> None:
        ts = 1_700_000_100.0
        for i in range(3):
            self.detector.record_completion(
                caller="worker-a",
                provider="openai",
                normalized_path="/v1/chat/completions",
                status_code=429,
                cost_usd=0.0,
                now=ts + i,
            )

        body = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "different prompt"}]}
        tok = analyze_llm_request_tokens("openai", "/v1/chat/completions", body)
        rep = self.detector.inspect_request(
            caller="worker-a",
            environment="prod",
            provider="openai",
            path="/v1/chat/completions",
            body_json=body,
            raw_body=json.dumps(body).encode("utf-8"),
            token_analysis=tok,
            protection_mode="enforce",
            now=ts + 4,
        )
        self.assertTrue(rep.blocked)
        self.assertEqual(rep.block_reason, "retry_storm")

        # Test daily budget breach
        self.detector.record_completion(
            caller="worker-b",
            provider="openai",
            normalized_path="/v1/chat/completions",
            status_code=200,
            cost_usd=12.0,
            now=ts + 5,
        )
        rep_budget = self.detector.inspect_request(
            caller="worker-b",
            environment="prod",
            provider="openai",
            path="/v1/chat/completions",
            body_json=body,
            raw_body=json.dumps(body).encode("utf-8"),
            token_analysis=tok,
            protection_mode="enforce",
            now=ts + 6,
        )
        self.assertTrue(rep_budget.blocked)
        self.assertEqual(rep_budget.block_reason, "daily_budget_exceeded")


if __name__ == "__main__":
    unittest.main()
