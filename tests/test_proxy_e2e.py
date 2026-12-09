"""End-to-end integration tests for Shadow API proxy, streaming SSE, circuit breaker, and dashboard APIs."""

import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from shadow_proxy.config import ProxyConfig
from shadow_proxy.proxy_server import ShadowProxyRuntime
from shadow_proxy.simulator import run_scenario


class TestProxyEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        db_path = str(Path(self._tmpdir.name) / "test_shadow.db")
        cfg = ProxyConfig(
            host="127.0.0.1",
            port=0,
            mock_port=0,
            start_mock_upstream=True,
            default_mock_mode=True,
            db_path=db_path,
            mode="alert",
        )
        cfg.thresholds.loop_repeat_threshold = 4
        cfg.thresholds.loop_window_seconds = 15
        self.runtime = ShadowProxyRuntime(cfg)
        self.proxy_port, _ = self.runtime.start()
        self.base_url = f"http://127.0.0.1:{self.proxy_port}"

    def tearDown(self) -> None:
        self.runtime.stop()
        self._tmpdir.cleanup()

    def _request(
        self,
        path: str,
        method: str = "GET",
        payload: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes, dict[str, str]]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req_headers = dict(headers or {})
        if data is not None:
            req_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=req_headers, method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=10.0) as resp:
                return int(resp.status), resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            body = exc.read()
            exc.close()
            return int(exc.code), body, dict(exc.headers)

    def test_openai_json_and_streaming_sse_and_header_redaction(self) -> None:
        status, raw, hdrs = self._request(
            "/proxy/openai/v1/chat/completions",
            method="POST",
            payload={
                "model": "gpt-4o",
                "max_tokens": 30,
                "messages": [{"role": "user", "content": "Say hi"}],
            },
            headers={
                "Authorization": "Bearer sk-secret-1234567890abcdef",
                "X-Shadow-Service": "checkout-api",
            },
        )
        self.assertEqual(status, 200)
        body = json.loads(raw.decode("utf-8"))
        self.assertIn("choices", body)
        self.assertIn("X-Shadow-Cost-Usd", hdrs)
        self.assertIn("model_overprovisioning", hdrs.get("X-Shadow-Warning", ""))

        # Verify Authorization secret is redacted in telemetry
        _, calls_raw, _ = self._request("/api/calls?limit=10")
        calls = json.loads(calls_raw.decode("utf-8"))["calls"]
        self.assertEqual(len(calls), 1)
        stored_auth = calls[0]["headers"].get("Authorization", "")
        self.assertNotIn("1234567890ab", stored_auth)
        self.assertIn("...", stored_auth)

        # Streaming SSE request
        sse_status, sse_raw, _ = self._request(
            "/v1/chat/completions",
            method="POST",
            payload={
                "model": "gpt-4o-mini",
                "stream": True,
                "messages": [{"role": "user", "content": "Stream a greeting"}],
            },
            headers={"X-Shadow-Service": "stream-ui"},
        )
        self.assertEqual(sse_status, 200)
        sse_text = sse_raw.decode("utf-8")
        self.assertIn("data: [DONE]", sse_text)

        _, calls_after, _ = self._request("/api/calls?limit=10")
        calls_list = json.loads(calls_after.decode("utf-8"))["calls"]
        self.assertEqual(calls_list[0]["caller"], "stream-ui")
        self.assertGreater(calls_list[0]["output_tokens"], 0)

    def test_enforce_mode_circuit_breaks_rogue_loop(self) -> None:
        # Switch to enforce mode via API
        cfg_status, _, _ = self._request("/api/config", method="POST", payload={"mode": "enforce"})
        self.assertEqual(cfg_status, 200)

        res = run_scenario(self.base_url, "rogue_loop")
        self.assertEqual(res["requests_sent"], 8)
        self.assertGreaterEqual(res["blocked_count"], 5)

        _, ov_raw, _ = self._request("/api/overview")
        ov = json.loads(ov_raw.decode("utf-8"))
        self.assertGreaterEqual(ov["blocked_calls"], 5)
        self.assertGreaterEqual(ov["open_alerts"], 1)

    def test_dashboard_assets_ssrf_guard_and_caller_quarantine(self) -> None:
        html_status, html_raw, _ = self._request("/dashboard")
        self.assertEqual(html_status, 200)
        self.assertIn(b"Shadow API", html_raw)

        # SSRF protection on custom target metadata IP
        ssrf_status, _, _ = self._request(
            "/proxy/custom/latest/meta-data/",
            method="GET",
            headers={"X-Shadow-Target": "http://169.254.169.254"},
        )
        self.assertEqual(ssrf_status, 404)

        # Manual caller quarantine blocks immediate request
        b_status, _, _ = self._request(
            "/api/callers/block",
            method="POST",
            payload={"caller": "bad-cron", "blocked": True},
        )
        self.assertEqual(b_status, 200)

        q_status, q_raw, _ = self._request(
            "/proxy/maps/maps/api/place/textsearch/json?query=tea",
            method="GET",
            headers={"X-Shadow-Service": "bad-cron"},
        )
        self.assertEqual(q_status, 429)
        self.assertEqual(json.loads(q_raw.decode("utf-8"))["error"]["reason"], "caller_blocked")

    def test_all_scenarios_webhooks_and_alert_lifecycle(self) -> None:
        for scenario in ("healthy_traffic", "prompt_bloat", "model_overprovisioning", "cloud_api_burst"):
            res = run_scenario(self.base_url, scenario)
            self.assertGreater(res["requests_sent"], 0)

        # Retry storm in enforce mode should block attempts after threshold
        self._request("/api/config", method="POST", payload={"mode": "enforce"})
        storm_res = run_scenario(self.base_url, "retry_storm")
        self.assertGreaterEqual(storm_res["blocked_count"], 1)

        _, alerts_raw, _ = self._request("/api/alerts?status=open")
        alerts = json.loads(alerts_raw.decode("utf-8"))["alerts"]
        rule_ids = {a["rule_id"] for a in alerts}
        self.assertIn("system_prompt_bloat", rule_ids)
        self.assertIn("model_overprovisioning", rule_ids)
        self.assertIn("retry_storm", rule_ids)

        # Acknowledge and resolve first alert
        first_id = alerts[0]["id"]
        ack_status, _, _ = self._request(
            f"/api/alerts/{first_id}/status", method="POST", payload={"status": "resolved"}
        )
        self.assertEqual(ack_status, 200)

        # Webhook local previews logged
        _, wh_raw, _ = self._request("/api/webhooks")
        webhooks = json.loads(wh_raw.decode("utf-8"))["webhooks"]
        self.assertGreater(len(webhooks), 0)

        # Reset clears everything cleanly
        r_status, _, _ = self._request("/api/reset", method="POST", payload={})
        self.assertEqual(r_status, 200)
        _, ov_raw, _ = self._request("/api/overview")
        self.assertEqual(json.loads(ov_raw.decode("utf-8"))["total_calls"], 0)


if __name__ == "__main__":
    unittest.main()
