"""Unit tests for token estimation, prompt breakdown, and LLM/Cloud cost math."""

import unittest

from shadow_proxy.pricing import (
    analyze_llm_request_tokens,
    compute_cost_usd,
    estimate_tokens_from_text,
    extract_actual_usage,
    lookup_model_pricing,
)


class TestPricingAndTokens(unittest.TestCase):
    def test_token_estimation_scales_reasonably(self) -> None:
        short_tok = estimate_tokens_from_text("Hello world")
        long_tok = estimate_tokens_from_text("word " * 400)
        self.assertGreater(short_tok, 0)
        self.assertLess(short_tok, 10)
        self.assertGreater(long_tok, 350)
        self.assertLess(long_tok, 700)

    def test_openai_message_breakdown_and_cache_hint(self) -> None:
        body = {
            "model": "gpt-4o",
            "max_tokens": 200,
            "messages": [
                {"role": "system", "content": "You are strict. " * 20},
                {"role": "user", "content": "First turn"},
                {"role": "assistant", "content": "First answer"},
                {"role": "user", "content": "Latest question"},
            ],
            "tools": [{"type": "function", "function": {"name": "get_order", "parameters": {"type": "object"}}}],
        }
        info = analyze_llm_request_tokens("openai", "/v1/chat/completions", body)
        self.assertTrue(info["is_llm"])
        self.assertEqual(info["model"], "gpt-4o")
        self.assertEqual(info["turn_count"], 4)
        self.assertEqual(info["max_output_tokens"], 200)
        self.assertGreater(info["system_tokens"], 40)
        self.assertGreater(info["history_tokens"], 2)
        self.assertGreater(info["user_tokens"], 1)
        self.assertGreater(info["tools_tokens"], 5)
        self.assertFalse(info["has_cache_hint"])

    def test_anthropic_cache_control_detection(self) -> None:
        body = {
            "model": "claude-3-7-sonnet-20250219",
            "system": [{"type": "text", "text": "Long manual " * 100, "cache_control": {"type": "ephemeral"}}],
            "messages": [{"role": "user", "content": "Hi"}],
        }
        info = analyze_llm_request_tokens("anthropic", "/v1/messages", body)
        self.assertTrue(info["has_cache_hint"])
        pricing = lookup_model_pricing("anthropic", info["model"])
        self.assertEqual(pricing.model, "claude-3-7-sonnet")

    def test_usage_extraction_across_providers(self) -> None:
        self.assertEqual(
            extract_actual_usage(
                "openai",
                {"usage": {"prompt_tokens": 120, "completion_tokens": 30, "prompt_tokens_details": {"cached_tokens": 40}}},
            ),
            (120, 30, 40),
        )
        self.assertEqual(
            extract_actual_usage(
                "anthropic",
                {"usage": {"input_tokens": 200, "output_tokens": 50, "cache_read_input_tokens": 80}},
            ),
            (200, 50, 80),
        )
        self.assertEqual(
            extract_actual_usage(
                "gemini",
                {"usageMetadata": {"promptTokenCount": 90, "candidatesTokenCount": 25}},
            ),
            (90, 25, 0),
        )

    def test_llm_and_cloud_cost_calculation(self) -> None:
        # 1M uncached input ($2.50) + 1M output ($10.00) on gpt-4o = $12.50
        cost = compute_cost_usd(
            is_llm=True,
            provider="openai",
            path="/v1/chat/completions",
            model="gpt-4o",
            input_tokens=1_000_000,
            output_tokens=1_000_000,
        )
        self.assertAlmostEqual(cost, 12.50, places=5)

        maps_cost = compute_cost_usd(
            is_llm=False,
            provider="maps",
            path="/maps/api/place/textsearch/json",
            model=None,
            input_tokens=0,
            output_tokens=0,
        )
        self.assertAlmostEqual(maps_cost, 0.032, places=5)


if __name__ == "__main__":
    unittest.main()
