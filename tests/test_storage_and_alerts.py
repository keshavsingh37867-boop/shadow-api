"""Unit tests for SQLite telemetry store, alert deduplication, and webhook delivery."""

import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from shadow_proxy.alerts import AlertManager, EventBroadcaster, format_webhook_payload
from shadow_proxy.config import ProxyConfig
from shadow_proxy.detector import Finding, PreflightReport
from shadow_proxy.storage import TelemetryStore


class TestStorageAndAlerts(unittest.TestCase):
    def test_alert_dedup_and_summary_rollups(self) -> None:
        store = TelemetryStore(":memory:")
        try:
            store.record_call(
                {
                    "ts": time.time(),
                    "caller": "billing-bot",
                    "environment": "prod",
                    "provider": "openai",
                    "method": "POST",
                    "path": "/v1/chat/completions",
                    "normalized_path": "/v1/chat/completions",
                    "model": "gpt-4o",
                    "is_llm": True,
                    "status_code": 200,
                    "latency_ms": 42.5,
                    "input_tokens": 500,
                    "output_tokens": 100,
                    "cost_usd": 0.00225,
                    "estimated_waste_usd": 0.001,
                    "efficiency_score": 72,
                    "blocked": False,
                    "fingerprint": "fp-123",
                    "max_severity": "warning",
                    "findings": [],
                }
            )
            summary = store.get_dashboard_summary(window_minutes=60)
            self.assertEqual(summary["total_calls"], 1)
            self.assertAlmostEqual(summary["window_spend_usd"], 0.00225, places=5)
            self.assertEqual(len(summary["timeline"]), 20)

            alert_doc = {
                "ts": 1000.0,
                "rule_id": "rogue_loop",
                "category": "loop",
                "severity": "critical",
                "caller": "billing-bot",
                "provider": "openai",
                "endpoint": "/v1/chat/completions",
                "fingerprint": "fp-123",
                "title": "Loop detected",
                "summary": "Repeated calls",
                "recommendation": "Deduplicate",
                "estimated_waste_usd": 0.01,
                "estimated_monthly_savings_usd": 45.0,
            }
            id1, notify1 = store.upsert_alert(alert_doc, cooldown_seconds=20)
            id2, notify2 = store.upsert_alert({**alert_doc, "ts": 1005.0}, cooldown_seconds=20)
            self.assertEqual(id1, id2)
            self.assertTrue(notify1)
            self.assertFalse(notify2)
            alerts = store.get_alerts(status="open")
            self.assertEqual(alerts[0]["occurrences"], 2)

            self.assertTrue(store.update_alert_status(id1, "resolved"))
            self.assertEqual(len(store.get_alerts(status="open")), 0)
        finally:
            store.close()

    def test_webhook_payload_and_local_delivery(self) -> None:
        received: list[dict] = []

        class SinkHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                received.append(json.loads(self.rfile.read(length).decode("utf-8")))
                self.send_response(200)
                self.end_headers()

        sink = HTTPServer(("127.0.0.1", 0), SinkHandler)
        sink_port = sink.server_address[1]
        t = threading.Thread(target=sink.serve_forever, daemon=True)
        t.start()

        cfg = ProxyConfig(
            db_path=":memory:",
            mode="alert",
            webhook_url=f"http://127.0.0.1:{sink_port}/hook",
            webhook_format="slack",
        )
        store = TelemetryStore(":memory:")
        broadcaster = EventBroadcaster()
        mgr = AlertManager(cfg, store, broadcaster)
        try:
            slack_sample = format_webhook_payload(
                webhook_format="slack",
                alert={
                    "rule_id": "rogue_loop",
                    "severity": "critical",
                    "title": "Loop detected",
                    "caller": "svc",
                    "provider": "openai",
                    "endpoint": "/v1/chat/completions",
                    "summary": "5x calls",
                    "recommendation": "Stop loop",
                    "estimated_monthly_savings_usd": 120.0,
                },
                mode="alert",
                projected_hourly_usd=18.5,
            )
            self.assertIn("blocks", slack_sample)

            report = PreflightReport(
                fingerprint="fp-hook",
                system_hash="",
                caller="svc",
                environment="prod",
                provider="openai",
                normalized_path="/v1/chat/completions",
                model="gpt-4o",
                is_llm=True,
                projected_hourly_burn_usd=18.5,
                findings=[
                    Finding(
                        rule_id="rogue_loop",
                        category="loop",
                        severity="critical",
                        title="Rogue loop",
                        summary="5x identical",
                        recommendation="Add cache",
                        estimated_waste_usd=0.05,
                        estimated_monthly_savings_usd=120.0,
                    )
                ],
            )
            mgr.process_report(report)
            deadline = time.time() + 3.0
            while not received and time.time() < deadline:
                time.sleep(0.05)
            self.assertEqual(len(received), 1)
            self.assertIn("blocks", received[0])
            logs = store.get_webhook_logs()
            self.assertTrue(logs[0]["delivered"])
            self.assertEqual(logs[0]["http_status"], 200)
        finally:
            mgr.stop()
            store.close()
            sink.shutdown()
            sink.server_close()


if __name__ == "__main__":
    unittest.main()
