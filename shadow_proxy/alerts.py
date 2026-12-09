"""Developer alert manager, SSE event broadcaster, and Slack/Discord webhook dispatcher."""

from __future__ import annotations

import json
import queue
import threading
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from shadow_proxy.config import ProxyConfig
from shadow_proxy.detector import PreflightReport
from shadow_proxy.storage import TelemetryStore


class EventBroadcaster:
    """Thread-safe fan-out broadcaster for Server-Sent Events (SSE) subscribers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: set[queue.Queue[str]] = set()

    def subscribe(self) -> queue.Queue[str]:
        q: queue.Queue[str] = queue.Queue(maxsize=128)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue[str]) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def publish(self, event_name: str, payload: dict[str, Any]) -> None:
        frame = f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"
        with self._lock:
            dead: list[queue.Queue[str]] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(frame)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._subscribers.discard(q)


def format_webhook_payload(
    *,
    webhook_format: str,
    alert: dict[str, Any],
    mode: str,
    projected_hourly_usd: float,
) -> dict[str, Any]:
    """Build a Slack Block Kit, Discord Embed, or generic JSON webhook payload."""
    sev = alert["severity"].upper()
    emoji = "🚨" if sev == "CRITICAL" else ("⚠️" if sev in {"HIGH", "WARNING"} else "ℹ️")
    headline = f"{emoji} [Shadow API • {sev}] {alert['title']}"
    details = (
        f"• *Service:* `{alert['caller']}`\n"
        f"• *Target:* `{alert['provider']}{alert['endpoint']}`\n"
        f"• *Projected Burn:* `${projected_hourly_usd:.2f}/hr`\n"
        f"• *Est. Monthly Savings:* `${alert.get('estimated_monthly_savings_usd', 0):.2f}/mo`\n"
        f"• *Mode:* `{mode}`\n"
        f"• *Summary:* {alert['summary']}\n"
        f"• *Fix:* {alert['recommendation']}"
    )

    if webhook_format == "discord":
        color = 0xEF4444 if sev == "CRITICAL" else (0xF59E0B if sev in {"HIGH", "WARNING"} else 0x3B82F6)
        return {
            "username": "Shadow API Guard",
            "embeds": [
                {
                    "title": headline,
                    "description": details.replace("*", "**"),
                    "color": color,
                    "footer": {"text": f"Rule: {alert['rule_id']}"},
                }
            ],
        }

    if webhook_format == "slack":
        return {
            "text": headline,
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": headline[:150]},
                },
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": details},
                },
            ],
        }

    return {
        "source": "shadow-api",
        "mode": mode,
        "projected_hourly_usd": projected_hourly_usd,
        "alert": alert,
    }


class AlertManager:
    """Coordinates alert persistence, console warnings, SSE broadcasts, and async webhooks."""

    def __init__(
        self,
        config: ProxyConfig,
        store: TelemetryStore,
        broadcaster: EventBroadcaster,
    ) -> None:
        self.config = config
        self.store = store
        self.broadcaster = broadcaster
        self._webhook_queue: queue.Queue[tuple[int | None, str, str, dict[str, Any]]] = queue.Queue(
            maxsize=256
        )
        self._stop_event = threading.Event()
        self._worker = threading.Thread(
            target=self._webhook_worker, name="shadow-webhook-worker", daemon=True
        )
        self._worker.start()

    def stop(self) -> None:
        self._stop_event.set()

    def send_test_webhook(self) -> dict[str, Any]:
        """Dispatch a synthetic test alert through the configured webhook pipeline."""
        sample_alert = {
            "id": None,
            "ts": time.time(),
            "rule_id": "test_webhook",
            "category": "budget",
            "severity": "warning",
            "caller": "shadow-api-console",
            "provider": "openai",
            "endpoint": "/v1/chat/completions",
            "fingerprint": "test-webhook",
            "title": "Test Alert: Shadow API Webhook Connected",
            "summary": "Developer triggered a test notification from the Shadow API dashboard.",
            "recommendation": "No action required — real rogue-loop and bill-spike alerts use this channel.",
            "estimated_waste_usd": 0.0,
            "estimated_monthly_savings_usd": 0.0,
        }
        payload = format_webhook_payload(
            webhook_format=self.config.webhook_format,
            alert=sample_alert,
            mode=self.config.mode,
            projected_hourly_usd=0.0,
        )
        target_url = self.config.webhook_url
        channel = self.config.webhook_format if target_url else f"{self.config.webhook_format}-preview"
        try:
            self._webhook_queue.put_nowait((None, channel, target_url, payload))
        except queue.Full:
            pass
        return {"queued": True, "channel": channel, "target_url": target_url or "local-preview"}

    def process_report(self, report: PreflightReport, now: float | None = None) -> list[int]:
        """Persist findings as deduplicated alerts and dispatch live notifications."""
        if not report.findings:
            return []

        ts = now if now is not None else time.time()
        alert_ids: list[int] = []
        cooldown = self.config.thresholds.alert_cooldown_seconds

        for finding in report.findings:
            alert_payload = {
                "ts": ts,
                "rule_id": finding.rule_id,
                "category": finding.category,
                "severity": finding.severity,
                "caller": report.caller,
                "provider": report.provider,
                "endpoint": report.normalized_path,
                "fingerprint": report.fingerprint,
                "title": finding.title,
                "summary": finding.summary,
                "recommendation": finding.recommendation,
                "suggested_fix_snippet": finding.suggested_fix_snippet,
                "estimated_waste_usd": finding.estimated_waste_usd,
                "estimated_monthly_savings_usd": finding.estimated_monthly_savings_usd,
            }
            alert_id, should_notify = self.store.upsert_alert(alert_payload, cooldown)
            alert_ids.append(alert_id)

            if should_notify:
                alert_payload["id"] = alert_id
                self.broadcaster.publish("alert", alert_payload)
                if self.config.mode in {"alert", "enforce"} and finding.severity in {
                    "warning",
                    "high",
                    "critical",
                }:
                    self._enqueue_webhook(alert_id, alert_payload, report.projected_hourly_burn_usd)

        return alert_ids

    def _enqueue_webhook(
        self, alert_id: int, alert: dict[str, Any], projected_hourly_usd: float
    ) -> None:
        payload = format_webhook_payload(
            webhook_format=self.config.webhook_format,
            alert=alert,
            mode=self.config.mode,
            projected_hourly_usd=projected_hourly_usd,
        )
        target_url = self.config.webhook_url
        channel = self.config.webhook_format if target_url else f"{self.config.webhook_format}-preview"
        try:
            self._webhook_queue.put_nowait((alert_id, channel, target_url, payload))
        except queue.Full:
            pass

    def _webhook_worker(self) -> None:
        while not self._stop_event.is_set():
            try:
                alert_id, channel, target_url, payload = self._webhook_queue.get(timeout=0.5)
            except queue.Empty:
                continue

            if not target_url:
                # Store preview payload even when no external webhook URL is configured
                self.store.record_webhook_log(
                    alert_id=alert_id,
                    channel=channel,
                    target_url="(local alert preview — set webhook_url to deliver)",
                    delivered=False,
                    http_status=None,
                    error_text="",
                    payload=payload,
                )
                continue

            delivered = False
            status: int | None = None
            err_msg = ""
            try:
                data = json.dumps(payload).encode("utf-8")
                req = urllib.request.Request(
                    target_url,
                    data=data,
                    headers={"Content-Type": "application/json", "User-Agent": "ShadowAPI-Proxy/0.1"},
                    method="POST",
                )
                target_host = (urlparse(target_url).hostname or "").lower()
                opener = (
                    urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    if target_host in {"127.0.0.1", "localhost", "::1"}
                    else urllib.request.build_opener()
                )
                with opener.open(req, timeout=5.0) as resp:
                    status = int(resp.status)
                    delivered = 200 <= status < 300
            except urllib.error.HTTPError as exc:
                status = exc.code
                err_msg = str(exc)
                exc.close()
            except Exception as exc:  # noqa: BLE001
                err_msg = str(exc)

            self.store.record_webhook_log(
                alert_id=alert_id,
                channel=channel,
                target_url=target_url,
                delivered=delivered,
                http_status=status,
                error_text=err_msg,
                payload=payload,
            )
