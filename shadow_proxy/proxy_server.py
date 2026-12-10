"""Lightweight HTTP/HTTPS monitoring proxy, SSE streamer, and dashboard API server."""

from __future__ import annotations

import gzip
import http.client
import ipaddress
import json
import mimetypes
import queue
import socket
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from shadow_proxy.alerts import AlertManager, EventBroadcaster
from shadow_proxy.config import ProxyConfig
from shadow_proxy.detector import AnomalyDetector, Finding
from shadow_proxy.mock_upstream import MockUpstreamServer
from shadow_proxy.optimizer import (
    CachedResponse,
    ResponseCache,
    build_optimization_plan,
    build_semantic_signature,
    extract_prompt_text,
    preview_prompt_optimization,
)
from shadow_proxy.pricing import (
    analyze_llm_request_tokens,
    compute_cost_usd,
    estimate_tokens_from_text,
    extract_actual_usage,
)
from shadow_proxy.privacy import inspect_payload_privacy, scan_and_scrub_text
from shadow_proxy.simulator import SCENARIOS, start_scenario_async
from shadow_proxy.storage import TelemetryStore

STATIC_DIR = Path(__file__).resolve().parent / "static"

_SENSITIVE_HEADERS = {
    "authorization",
    "x-api-key",
    "x-goog-api-key",
    "api-key",
    "cookie",
    "set-cookie",
    "proxy-authorization",
}
_HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Mask secrets in request headers before storing telemetry."""
    out: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk in _SENSITIVE_HEADERS:
            if len(v) > 10:
                out[k] = f"{v[:6]}...{v[-4:]}"
            else:
                out[k] = "***REDACTED***"
        else:
            out[k] = v
    return out


def _is_forbidden_metadata_ip(host: str) -> bool:
    """Prevent SSRF to cloud instance metadata endpoints (e.g. 169.254.169.254)."""
    clean = host.strip().lower()
    if clean in {"metadata.google.internal", "169.254.169.254"}:
        return True
    try:
        ip = ipaddress.ip_address(clean)
        return ip.is_link_local or ip.is_multicast
    except ValueError:
        return False


def _parse_sse_usage_and_text(raw_sse: bytes) -> tuple[int | None, int | None, int, str]:
    """Extract usage counts and streamed output text from buffered SSE lines."""
    text_chunks: list[str] = []
    in_tok: int | None = None
    out_tok: int | None = None
    cached_tok = 0

    for line in raw_sse.decode("utf-8", errors="ignore").splitlines():
        if not line.startswith("data:"):
            continue
        data_str = line[5:].strip()
        if not data_str or data_str == "[DONE]":
            continue
        try:
            frame = json.loads(data_str)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(frame, dict):
            continue

        # Accumulate OpenAI/Anthropic/Gemini text deltas for fallback estimation
        for choice in frame.get("choices") or []:
            if isinstance(choice, dict):
                delta = choice.get("delta") or {}
                if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                    text_chunks.append(delta["content"])
        delta_obj = frame.get("delta")
        if isinstance(delta_obj, dict) and isinstance(delta_obj.get("text"), str):
            text_chunks.append(delta_obj["text"])

        # Extract usage if emitted (OpenAI include_usage / Anthropic message_delta / Gemini)
        if "usage" in frame and isinstance(frame["usage"], dict):
            u = frame["usage"]
            if "prompt_tokens" in u or "completion_tokens" in u:
                in_tok = int(u.get("prompt_tokens") or in_tok or 0)
                out_tok = int(u.get("completion_tokens") or out_tok or 0)
                cached_tok = int(((u.get("prompt_tokens_details") or {}).get("cached_tokens")) or cached_tok)
            elif "input_tokens" in u or "output_tokens" in u:
                in_tok = int(u.get("input_tokens") or in_tok or 0)
                out_tok = int(u.get("output_tokens") or out_tok or 0)
        if frame.get("type") == "message_start" and isinstance(frame.get("message"), dict):
            msg_usage = frame["message"].get("usage")
            if isinstance(msg_usage, dict) and "input_tokens" in msg_usage:
                in_tok = int(msg_usage.get("input_tokens") or 0)
        if "usageMetadata" in frame and isinstance(frame["usageMetadata"], dict):
            m = frame["usageMetadata"]
            in_tok = int(m.get("promptTokenCount") or in_tok or 0)
            out_tok = int(m.get("candidatesTokenCount") or out_tok or 0)

    return in_tok, out_tok, cached_tok, "".join(text_chunks)


class ShadowProxyRuntime:
    """Shared state container for the HTTP proxy, detector, store, alerts, and mock server."""

    def __init__(self, config: ProxyConfig) -> None:
        self.config = config
        self.store = TelemetryStore(config.db_path)
        self.broadcaster = EventBroadcaster()
        self.detector = AnomalyDetector(config.thresholds)
        day_utc, spend_today = self.store.get_today_spend_usd()
        per_caller_today = self.store.get_today_spend_by_caller()
        self.detector.seed_daily_spend(day_utc, spend_today, per_caller_today)
        merged_budgets = {**self.store.get_service_budgets(), **config.service_budgets}
        config.service_budgets = dict(merged_budgets)
        self.detector.set_service_budgets(merged_budgets)
        self.alerts = AlertManager(config, self.store, self.broadcaster)
        self.cache = ResponseCache(max_entries=512)
        self.mock_server: MockUpstreamServer | None = None
        self._http_server: ThreadingHTTPServer | None = None
        self._server_thread: threading.Thread | None = None

    def start(self) -> tuple[int, int | None]:
        """Start mock upstream (if enabled) and the main Shadow API proxy server."""
        mock_port: int | None = None
        if self.config.start_mock_upstream:
            self.mock_server = MockUpstreamServer(host="127.0.0.1", port=self.config.mock_port)
            mock_port = self.mock_server.start()
            self.config.mock_port = mock_port

        handler_cls = _make_handler(self)
        self._http_server = ThreadingHTTPServer(
            (self.config.host, self.config.port), handler_cls
        )
        self.config.port = int(self._http_server.server_address[1])
        self._server_thread = threading.Thread(
            target=self._http_server.serve_forever, name="shadow-proxy-http", daemon=True
        )
        self._server_thread.start()
        return self.config.port, mock_port

    def serve_forever(self) -> None:
        """Start and block on the HTTP server until interrupted."""
        proxy_port, mock_port = self.start()
        mock_note = f"http://127.0.0.1:{mock_port}" if mock_port else "disabled"
        print(
            f"[Shadow API] Proxy listening on http://{self.config.host}:{proxy_port} "
            f"(Dashboard: http://{self.config.host}:{proxy_port}/dashboard | "
            f"Mode: {self.config.mode} | Mock upstream: {mock_note})",
            flush=True,
        )
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            self.stop()

    def stop(self) -> None:
        """Gracefully shut down HTTP servers, worker threads, and SQLite connection."""
        self.alerts.stop()
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()
            self._http_server = None
        if self.mock_server is not None:
            self.mock_server.stop()
            self.mock_server = None
        self.store.close()

    def resolve_upstream(
        self, req_path: str, req_headers: dict[str, str]
    ) -> tuple[str, str, str] | None:
        """Resolve (provider_label, target_base_url, upstream_path) or None if unroutable."""
        use_mock = (
            req_headers.get("X-Shadow-Mode", "").strip().lower() == "mock"
            or self.config.default_mock_mode
        )
        mock_base = f"http://127.0.0.1:{self.config.mock_port}"

        if req_path.startswith("/proxy/"):
            rest = req_path[len("/proxy/") :]
            parts = rest.split("/", 1)
            provider = parts[0].lower()
            upstream_path = "/" + (parts[1] if len(parts) > 1 else "")

            if provider == "custom":
                target = req_headers.get("X-Shadow-Target", "").strip()
                if not target:
                    return None
                parsed = urlparse(target)
                host = parsed.hostname or ""
                if parsed.scheme not in {"http", "https"} or not host:
                    return None
                if _is_forbidden_metadata_ip(host):
                    return None
                allowed_hosts = set(self.config.allowed_custom_hosts)
                for url in self.config.upstreams.values():
                    h = urlparse(url).hostname
                    if h:
                        allowed_hosts.add(h)
                if not self.config.allow_custom_targets or host not in allowed_hosts:
                    return None
                base = f"{parsed.scheme}://{parsed.netloc}"
                base_prefix = parsed.path.rstrip("/")
                return "custom", base, f"{base_prefix}{upstream_path}"

            if provider == "mock":
                return "openai", mock_base, upstream_path

            if provider in self.config.upstreams:
                target_base = (
                    mock_base
                    if (use_mock and self.mock_server is not None)
                    else self.config.upstreams[provider]
                )
                return provider, target_base, upstream_path
            return None

        # Drop-in OpenAI / Anthropic / Gemini root compatibility paths
        if req_path.startswith("/v1/chat/completions") or req_path.startswith("/v1/embeddings"):
            base = mock_base if (use_mock and self.mock_server is not None) else self.config.upstreams["openai"]
            return "openai", base, req_path
        if req_path.startswith("/v1/messages"):
            base = mock_base if (use_mock and self.mock_server is not None) else self.config.upstreams["anthropic"]
            return "anthropic", base, req_path
        if req_path.startswith("/v1beta/"):
            base = mock_base if (use_mock and self.mock_server is not None) else self.config.upstreams["gemini"]
            return "gemini", base, req_path

        return None


def _make_handler(runtime: ShadowProxyRuntime) -> type[BaseHTTPRequestHandler]:
    class ShadowProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _read_body_bytes(self) -> bytes:
            length = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(length) if length > 0 else b""

        def _send_json(self, status: int, data: Any, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _serve_static(self, rel_path: str) -> None:
            safe_rel = rel_path.lstrip("/").split("?", 1)[0]
            target = (STATIC_DIR / safe_rel).resolve()
            if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
                self._send_json(404, {"error": "Static asset not found"})
                return
            mime, _ = mimetypes.guess_type(str(target))
            data = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _handle_sse_events(self) -> None:
            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            sub_q = runtime.broadcaster.subscribe()
            try:
                self.wfile.write(b"event: connected\ndata: {\"ok\":true}\n\n")
                self.wfile.flush()
                while True:
                    try:
                        frame = sub_q.get(timeout=15.0)
                        self.wfile.write(frame.encode("utf-8"))
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                runtime.broadcaster.unsubscribe(sub_q)

        def _handle_management_get(self, parsed_path: str, query: dict[str, list[str]]) -> bool:
            if parsed_path in {"/", "/dashboard"}:
                self._serve_static("index.html")
                return True
            if parsed_path.startswith("/static/"):
                self._serve_static(parsed_path[len("/static/") :])
                return True
            if parsed_path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "mode": runtime.config.mode,
                        "mock_upstream": runtime.mock_server is not None,
                    },
                )
                return True
            if parsed_path == "/api/events":
                self._handle_sse_events()
                return True
            if parsed_path == "/api/overview":
                win = int((query.get("window") or ["60"])[0])
                summary = runtime.store.get_dashboard_summary(window_minutes=max(5, min(1440, win)))
                summary["config"] = runtime.config.to_dict()
                summary["blocked_callers"] = runtime.detector.get_blocked_callers()
                summary["service_budgets"] = runtime.detector.get_service_budgets()
                summary["cache_stats"] = runtime.cache.stats()
                summary["scenarios"] = SCENARIOS
                self._send_json(200, summary)
                return True
            if parsed_path == "/api/export/calls.csv":
                csv_text = runtime.store.export_calls_csv(limit=1000).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header(
                    "Content-Disposition", 'attachment; filename="shadow-api-telemetry.csv"'
                )
                self.send_header("Content-Length", str(len(csv_text)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(csv_text)
                return True
            if parsed_path == "/api/calls":
                limit = int((query.get("limit") or ["60"])[0])
                caller = (query.get("caller") or [None])[0]
                self._send_json(200, {"calls": runtime.store.get_recent_calls(limit=limit, caller=caller)})
                return True
            if parsed_path == "/api/alerts":
                status = (query.get("status") or ["all"])[0]
                limit = int((query.get("limit") or ["60"])[0])
                self._send_json(200, {"alerts": runtime.store.get_alerts(status=status, limit=limit)})
                return True
            if parsed_path == "/api/webhooks":
                self._send_json(200, {"webhooks": runtime.store.get_webhook_logs(limit=30)})
                return True
            if parsed_path == "/api/config":
                self._send_json(200, runtime.config.to_dict())
                return True
            return False

        def _handle_management_post(self, parsed_path: str) -> bool:
            if not parsed_path.startswith("/api/"):
                return False

            raw = self._read_body_bytes()
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:  # noqa: BLE001
                self._send_json(400, {"error": "Invalid JSON body"})
                return True

            if parsed_path == "/api/config":
                runtime.config.update_from_dict(body)
                if "service_budgets" in body:
                    for k, v in runtime.config.service_budgets.items():
                        runtime.store.set_service_budget(k, v)
                    runtime.detector.set_service_budgets(runtime.config.service_budgets)
                runtime.broadcaster.publish("config", runtime.config.to_dict())
                self._send_json(200, runtime.config.to_dict())
                return True

            if parsed_path == "/api/services/budget":
                caller = str(body.get("caller") or "").strip()
                if not caller:
                    self._send_json(400, {"error": "caller is required"})
                    return True
                raw_cap = body.get("daily_budget_usd")
                cap = float(raw_cap) if raw_cap not in (None, "", 0, 0.0) else None
                runtime.store.set_service_budget(caller, cap)
                runtime.detector.set_service_budget(caller, cap)
                runtime.config.service_budgets = runtime.detector.get_service_budgets()
                runtime.broadcaster.publish(
                    "service_budget", {"caller": caller, "daily_budget_usd": cap}
                )
                self._send_json(
                    200,
                    {"ok": True, "service_budgets": runtime.detector.get_service_budgets()},
                )
                return True

            if parsed_path.startswith("/api/alerts/") and parsed_path.endswith("/status"):
                parts = parsed_path.strip("/").split("/")
                if len(parts) == 4:
                    try:
                        alert_id = int(parts[2])
                    except ValueError:
                        self._send_json(400, {"error": "Invalid alert ID"})
                        return True
                    ok = runtime.store.update_alert_status(alert_id, str(body.get("status", "")))
                    if ok:
                        runtime.broadcaster.publish("alert_updated", {"id": alert_id, "status": body.get("status")})
                        self._send_json(200, {"ok": True})
                    else:
                        self._send_json(404, {"error": "Alert not found or invalid status"})
                    return True

            if parsed_path == "/api/callers/block":
                caller = str(body.get("caller") or "").strip()
                if not caller:
                    self._send_json(400, {"error": "caller is required"})
                    return True
                blocked = bool(body.get("blocked", True))
                runtime.detector.set_caller_blocked(caller, blocked)
                runtime.broadcaster.publish("caller_block", {"caller": caller, "blocked": blocked})
                self._send_json(
                    200,
                    {"ok": True, "blocked_callers": runtime.detector.get_blocked_callers()},
                )
                return True

            if parsed_path == "/api/simulate":
                scenario_id = str(body.get("scenario") or "").strip()
                if scenario_id not in SCENARIOS:
                    self._send_json(400, {"error": f"Unknown scenario '{scenario_id}'"})
                    return True
                if scenario_id == "baseline_surge_demo":
                    # Seed 5 calm 10s historical slices (~1 call/slice) so Z-score learns real baseline
                    now = time.time()
                    slice_sec = max(2, runtime.config.thresholds.baseline_slice_seconds)
                    cur_slice = int(now // slice_sec)
                    with runtime.detector._lock:
                        b_slices = runtime.detector._baseline_slices["newsletter-worker"]
                        b_slices.clear()
                        for offset in range(5, 0, -1):
                            b_slices.append([cur_slice - offset, 1])
                proxy_base = f"http://127.0.0.1:{runtime.config.port}"
                start_scenario_async(
                    proxy_base,
                    scenario_id,
                    on_done=lambda res: runtime.broadcaster.publish("simulation", res),
                )
                self._send_json(202, {"started": True, "scenario": scenario_id})
                return True

            if parsed_path == "/api/reset":
                runtime.store.clear_all()
                runtime.detector.reset_runtime_state()
                runtime.cache.clear()
                runtime.broadcaster.publish("reset", {"ok": True})
                self._send_json(200, {"ok": True})
                return True

            if parsed_path == "/api/optimize/preview":
                result = preview_prompt_optimization(
                    provider=str(body.get("provider") or "openai"),
                    model=str(body.get("model") or "gpt-4o"),
                    system_prompt=str(body.get("system_prompt") or ""),
                    user_prompt=str(body.get("user_prompt") or ""),
                    history_turns=int(body.get("history_turns") or 0),
                    max_tokens=(
                        int(body["max_tokens"])
                        if body.get("max_tokens") not in (None, "", 0)
                        else None
                    ),
                    monthly_calls=int(body.get("monthly_calls") or 10000),
                    config=runtime.config,
                )
                self._send_json(200, result)
                return True

            if parsed_path == "/api/webhooks/test":
                info = runtime.alerts.send_test_webhook()
                self._send_json(202, info)
                return True

            self._send_json(404, {"error": "Unknown API endpoint"})
            return True

        def _forward_and_monitor(self) -> None:
            resolved = runtime.resolve_upstream(self.path, dict(self.headers))
            if resolved is None:
                self._send_json(
                    404,
                    {
                        "error": "Unknown proxy route or disallowed X-Shadow-Target",
                        "hint": "Use /proxy/<provider>/... (openai, anthropic, gemini, stripe, maps, mock) or /v1/...",
                    },
                )
                return

            provider, target_base, upstream_path = resolved
            raw_body = self._read_body_bytes()
            req_headers = dict(self.headers)
            caller = (
                req_headers.get("X-Shadow-Service")
                or req_headers.get("X-Shadow-Caller")
                or (req_headers.get("User-Agent") or "").split("/", 1)[0].strip()
                or self.client_address[0]
            )[:64]
            environment = (req_headers.get("X-Shadow-Env") or "dev")[:32]

            body_json: dict[str, Any] | None = None
            if raw_body:
                try:
                    parsed = json.loads(raw_body.decode("utf-8"))
                    if isinstance(parsed, dict):
                        body_json = parsed
                except Exception:  # noqa: BLE001
                    body_json = None

            effective_pii_mode = (
                "alert"
                if runtime.config.mode == "audit" and runtime.config.pii_guard_mode == "redact"
                else runtime.config.pii_guard_mode
            )
            privacy_res = inspect_payload_privacy(body_json, mode=effective_pii_mode)
            working_body = privacy_res.scrubbed_body
            working_raw_body = (
                json.dumps(working_body).encode("utf-8")
                if privacy_res.redacted and isinstance(working_body, dict)
                else raw_body
            )

            token_analysis = analyze_llm_request_tokens(provider, upstream_path, working_body)
            report = runtime.detector.inspect_request(
                caller=caller,
                environment=environment,
                provider=provider,
                path=upstream_path,
                body_json=working_body,
                raw_body=working_raw_body,
                token_analysis=token_analysis,
                protection_mode=runtime.config.mode,
                kill_switch_active=runtime.config.emergency_kill_switch,
            )

            if privacy_res.has_leaks:
                kinds = ", ".join(privacy_res.summary_labels())
                action_msg = (
                    "Outbound payload scrubbed before leaving your network."
                    if privacy_res.redacted
                    else "Detected in outbound prompt (enable auto-redact to scrub)."
                )
                report.findings.insert(
                    0,
                    Finding(
                        rule_id="pii_secret_leak",
                        category="privacy",
                        severity=privacy_res.max_severity,
                        title=f"Sensitive secret/PII detected ({kinds})",
                        summary=f"Outbound prompt from '{caller}' contained sensitive patterns: {kinds}. {action_msg}",
                        recommendation="Strip API keys, tokens, cards, and customer PII before calling external LLM APIs.",
                    ),
                )

            safe_preview = token_analysis["prompt_preview"][: runtime.config.prompt_preview_chars]
            if privacy_res.has_leaks and safe_preview:
                safe_preview, _ = scan_and_scrub_text(safe_preview, redact=True)

            shadow_req_id = f"shd_{uuid.uuid4().hex[:12]}"
            start_ts = time.perf_counter()

            # Circuit breaker active block
            if report.blocked:
                runtime.alerts.process_report(report)
                avoided_usd = round(report.estimated_typical_cost_usd, 6)
                call_record = {
                    "ts": time.time(),
                    "caller": caller,
                    "environment": environment,
                    "provider": provider,
                    "method": self.command,
                    "path": upstream_path,
                    "normalized_path": report.normalized_path,
                    "model": report.model,
                    "original_model": report.model,
                    "is_llm": report.is_llm,
                    "status_code": 429,
                    "latency_ms": (time.perf_counter() - start_ts) * 1000.0,
                    "input_tokens": report.estimated_input_tokens,
                    "output_tokens": 0,
                    "cached_tokens": 0,
                    "system_tokens": token_analysis["system_tokens"],
                    "history_tokens": token_analysis["history_tokens"],
                    "tools_tokens": token_analysis["tools_tokens"],
                    "cost_usd": 0.0,
                    "saved_usd": 0.0,
                    "avoided_usd": avoided_usd,
                    "estimated_waste_usd": sum(f.estimated_waste_usd for f in report.findings),
                    "efficiency_score": report.prompt_efficiency_score,
                    "cache_hit": False,
                    "cache_match_type": "miss",
                    "cache_similarity": 0.0,
                    "baseline_z_score": report.baseline_z_score,
                    "privacy_findings": privacy_res.summary_labels(),
                    "privacy_redacted": privacy_res.redacted,
                    "optimization_applied": "",
                    "blocked": True,
                    "block_reason": report.block_reason,
                    "fingerprint": report.fingerprint,
                    "max_severity": report.max_severity(),
                    "findings": [f.to_dict() for f in report.findings],
                    "prompt_preview": safe_preview if runtime.config.store_prompt_preview else "",
                    "headers": redact_headers(req_headers),
                }
                call_id = runtime.store.record_call(call_record)
                call_record["id"] = call_id
                runtime.broadcaster.publish("call", call_record)

                self._send_json(
                    429,
                    {
                        "error": {
                            "type": "shadow_api_circuit_breaker",
                            "reason": report.block_reason,
                            "message": report.block_detail,
                            "caller": caller,
                            "retry_after_seconds": report.retry_after_seconds,
                            "avoided_usd": avoided_usd,
                            "findings": [f.to_dict() for f in report.findings],
                        }
                    },
                    extra_headers={
                        "Retry-After": str(max(1, report.retry_after_seconds)),
                        "X-Shadow-Request-Id": shadow_req_id,
                        "X-Shadow-Blocked": report.block_reason or "blocked",
                        "X-Shadow-Avoided-Usd": f"{avoided_usd:.6f}",
                        "X-Shadow-Baseline-Z": f"{report.baseline_z_score:.2f}",
                        "X-Shadow-Efficiency-Score": str(report.prompt_efficiency_score),
                    },
                )
                return

            # Active Response Cache check (never cache prompts with detected secrets/PII or in audit mode)
            cacheable = (
                runtime.config.mode != "audit"
                and runtime.config.auto_cache_enabled
                and not privacy_res.has_leaks
                and ResponseCache.is_cacheable(
                    method=self.command,
                    provider=provider,
                    is_llm=report.is_llm,
                    body_json=working_body,
                    req_headers=req_headers,
                )
            )
            cache_key = (
                ResponseCache.build_key(
                    caller=caller,
                    provider=provider,
                    method=self.command,
                    path=upstream_path,
                    model=report.model,
                    body_json=working_body,
                    raw_body=working_raw_body,
                )
                if cacheable
                else ""
            )
            sem_enabled = bool(
                cacheable and runtime.config.semantic_cache_enabled and report.is_llm
            )
            sem_scope = (
                f"{caller}|{provider}|{report.normalized_path}|{report.model or ''}"
                if sem_enabled
                else ""
            )
            sem_vec, sem_nums = (
                build_semantic_signature(extract_prompt_text(working_body))
                if sem_enabled
                else ({}, frozenset())
            )
            warning_header = ",".join(f.rule_id for f in report.findings)

            if cacheable and cache_key:
                cached, match_type, sim_score = runtime.cache.lookup(
                    cache_key,
                    semantic_enabled=sem_enabled,
                    semantic_scope=sem_scope,
                    semantic_vec=sem_vec,
                    semantic_nums=sem_nums,
                    similarity_threshold=runtime.config.semantic_similarity_threshold,
                )
                if cached is not None:
                    latency_ms = (time.perf_counter() - start_ts) * 1000.0
                    saved_usd = round(cached.baseline_cost_usd, 6)
                    proj_hr, proj_day = runtime.detector.record_completion(
                        caller=caller,
                        provider=provider,
                        normalized_path=report.normalized_path,
                        status_code=cached.status_code,
                        cost_usd=0.0,
                    )
                    report.projected_hourly_burn_usd = proj_hr
                    report.projected_daily_burn_usd = proj_day
                    runtime.alerts.process_report(report)

                    opt_label = (
                        f"semantic_cache:{sim_score:.2f}"
                        if match_type == "semantic"
                        else "response_cache"
                    )
                    cache_hdr_val = "SEMANTIC-HIT" if match_type == "semantic" else "HIT"

                    self.send_response(cached.status_code)
                    for hk, hv in cached.headers:
                        if hk.lower() in _HOP_BY_HOP_HEADERS:
                            continue
                        self.send_header(hk, hv)
                    self.send_header("Content-Length", str(len(cached.body_bytes)))
                    self.send_header("X-Shadow-Request-Id", shadow_req_id)
                    self.send_header("X-Shadow-Cache", cache_hdr_val)
                    if match_type == "semantic":
                        self.send_header("X-Shadow-Cache-Similarity", f"{sim_score:.3f}")
                    self.send_header("X-Shadow-Cost-Usd", "0.000000")
                    self.send_header("X-Shadow-Saved-Usd", f"{saved_usd:.6f}")
                    self.send_header("X-Shadow-Optimized", opt_label)
                    self.send_header("X-Shadow-Baseline-Z", f"{report.baseline_z_score:.2f}")
                    self.send_header("X-Shadow-Efficiency-Score", str(report.prompt_efficiency_score))
                    if warning_header:
                        self.send_header("X-Shadow-Warning", warning_header)
                    self.end_headers()
                    self.wfile.write(cached.body_bytes)

                    call_record = {
                        "ts": time.time(),
                        "caller": caller,
                        "environment": environment,
                        "provider": provider,
                        "method": self.command,
                        "path": upstream_path,
                        "normalized_path": report.normalized_path,
                        "model": cached.model or report.model,
                        "original_model": report.model,
                        "is_llm": report.is_llm,
                        "status_code": cached.status_code,
                        "latency_ms": latency_ms,
                        "input_tokens": cached.input_tokens,
                        "output_tokens": cached.output_tokens,
                        "cached_tokens": cached.input_tokens if report.is_llm else 0,
                        "system_tokens": token_analysis["system_tokens"],
                        "history_tokens": token_analysis["history_tokens"],
                        "tools_tokens": token_analysis["tools_tokens"],
                        "cost_usd": 0.0,
                        "saved_usd": saved_usd,
                        "avoided_usd": 0.0,
                        "estimated_waste_usd": 0.0,
                        "efficiency_score": report.prompt_efficiency_score,
                        "cache_hit": True,
                        "cache_match_type": match_type,
                        "cache_similarity": sim_score,
                        "baseline_z_score": report.baseline_z_score,
                        "privacy_findings": [],
                        "privacy_redacted": False,
                        "optimization_applied": opt_label,
                        "blocked": False,
                        "block_reason": None,
                        "fingerprint": report.fingerprint,
                        "max_severity": report.max_severity(),
                        "findings": [f.to_dict() for f in report.findings],
                        "prompt_preview": safe_preview if runtime.config.store_prompt_preview else "",
                        "headers": redact_headers(req_headers),
                    }
                    call_id = runtime.store.record_call(call_record)
                    call_record["id"] = call_id
                    runtime.broadcaster.publish("call", call_record)
                    return

            # Active Optimization Rewrite (model auto-downgrade, safe token caps, history trim)
            opt_plan = build_optimization_plan(
                provider=provider,
                path=upstream_path,
                body_json=working_body,
                raw_body=working_raw_body,
                token_analysis=token_analysis,
                report=report,
                config=runtime.config,
            )
            forward_raw_body = opt_plan.modified_raw_body
            executed_model = opt_plan.executed_model
            opt_tags = list(opt_plan.optimizations_applied)
            if privacy_res.redacted:
                opt_tags.append("pii_redacted")
            opt_tag = ",".join(opt_tags)

            # Forward upstream over HTTP or HTTPS
            parsed_base = urlparse(target_base)
            is_local_mock = parsed_base.hostname in {"127.0.0.1", "localhost"} and parsed_base.port == runtime.config.mock_port
            forward_headers: dict[str, str] = {}
            for k, v in req_headers.items():
                lk = k.lower()
                if lk in _HOP_BY_HOP_HEADERS or lk == "accept-encoding":
                    continue
                if lk.startswith("x-shadow-") and not (is_local_mock and lk == "x-shadow-mode"):
                    continue
                if lk == "x-mock-status" and not is_local_mock:
                    continue
                forward_headers[k] = v
            forward_headers["Accept-Encoding"] = "identity"
            if forward_raw_body:
                forward_headers["Content-Length"] = str(len(forward_raw_body))

            conn: http.client.HTTPConnection | None = None
            try:
                port = parsed_base.port or (443 if parsed_base.scheme == "https" else 80)
                if parsed_base.scheme == "https":
                    ctx = ssl.create_default_context()
                    conn = http.client.HTTPSConnection(
                        parsed_base.hostname,
                        port,
                        timeout=runtime.config.request_timeout_seconds,
                        context=ctx,
                    )
                else:
                    conn = http.client.HTTPConnection(
                        parsed_base.hostname,
                        port,
                        timeout=runtime.config.request_timeout_seconds,
                    )

                conn.request(
                    self.command,
                    upstream_path,
                    body=forward_raw_body or None,
                    headers=forward_headers,
                )
                upstream_resp = conn.getresponse()
                status_code = int(upstream_resp.status)
                resp_headers = list(upstream_resp.getheaders())
                content_type = upstream_resp.getheader("Content-Type", "")
                content_encoding = upstream_resp.getheader("Content-Encoding", "").lower()

                is_sse = "text/event-stream" in content_type.lower()
                saved_usd = 0.0

                if is_sse:
                    self.close_connection = True
                    self.send_response(status_code)
                    for hk, hv in resp_headers:
                        if hk.lower() in _HOP_BY_HOP_HEADERS or hk.lower() == "content-length":
                            continue
                        self.send_header(hk, hv)
                    self.send_header("Connection", "close")
                    self.send_header("X-Shadow-Request-Id", shadow_req_id)
                    self.send_header("X-Shadow-Efficiency-Score", str(report.prompt_efficiency_score))
                    if opt_tag:
                        self.send_header("X-Shadow-Optimized", opt_tag)
                    if executed_model and executed_model != report.model:
                        self.send_header("X-Shadow-Original-Model", report.model or "")
                        self.send_header("X-Shadow-Executed-Model", executed_model)
                    if warning_header:
                        self.send_header("X-Shadow-Warning", warning_header)
                    self.end_headers()

                    sse_buffer = bytearray()
                    while True:
                        chunk = upstream_resp.read(4096)
                        if not chunk:
                            break
                        sse_buffer.extend(chunk)
                        self.wfile.write(chunk)
                        self.wfile.flush()

                    actual_in, actual_out, cached_tok, streamed_text = _parse_sse_usage_and_text(
                        bytes(sse_buffer)
                    )
                    in_tok = actual_in if actual_in is not None else opt_plan.estimated_input_tokens_after
                    out_tok = (
                        actual_out
                        if actual_out is not None
                        else estimate_tokens_from_text(streamed_text)
                    )
                else:
                    resp_bytes = upstream_resp.read()
                    if content_encoding == "gzip":
                        try:
                            decoded_bytes = gzip.decompress(resp_bytes)
                        except Exception:  # noqa: BLE001
                            decoded_bytes = resp_bytes
                    else:
                        decoded_bytes = resp_bytes

                    resp_json: dict[str, Any] | None = None
                    if "json" in content_type.lower() or decoded_bytes.lstrip().startswith(b"{"):
                        try:
                            parsed_resp = json.loads(decoded_bytes.decode("utf-8"))
                            if isinstance(parsed_resp, dict):
                                resp_json = parsed_resp
                        except Exception:  # noqa: BLE001
                            resp_json = None

                    actual_in, actual_out, cached_tok = extract_actual_usage(provider, resp_json)
                    in_tok = actual_in if actual_in is not None else opt_plan.estimated_input_tokens_after
                    out_tok = actual_out if actual_out is not None else 0

                    actual_cost = (
                        compute_cost_usd(
                            is_llm=report.is_llm,
                            provider=provider,
                            path=upstream_path,
                            model=executed_model,
                            input_tokens=in_tok,
                            output_tokens=out_tok,
                            cached_tokens=cached_tok,
                            payload_bytes=len(forward_raw_body),
                        )
                        if status_code < 500 and status_code != 429
                        else 0.0
                    )

                    baseline_cost = (
                        compute_cost_usd(
                            is_llm=report.is_llm,
                            provider=provider,
                            path=upstream_path,
                            model=report.model,
                            input_tokens=max(in_tok, report.estimated_input_tokens),
                            output_tokens=out_tok,
                            cached_tokens=cached_tok,
                            payload_bytes=len(raw_body),
                        )
                        if status_code < 500 and status_code != 429
                        else 0.0
                    )
                    if opt_plan.optimizations_applied and status_code < 400:
                        saved_usd = max(0.0, round(baseline_cost - actual_cost, 6))

                    if cacheable and cache_key and status_code == 200:
                        runtime.cache.put(
                            CachedResponse(
                                cache_key=cache_key,
                                status_code=status_code,
                                headers=resp_headers,
                                body_bytes=resp_bytes,
                                model=executed_model,
                                input_tokens=in_tok,
                                output_tokens=out_tok,
                                baseline_cost_usd=max(baseline_cost, actual_cost),
                                created_at=time.time(),
                                expires_at=time.time() + runtime.config.cache_ttl_seconds,
                                semantic_scope=sem_scope,
                                semantic_vec=sem_vec,
                                semantic_nums=sem_nums,
                            )
                        )

                    self.send_response(status_code)
                    for hk, hv in resp_headers:
                        if hk.lower() in _HOP_BY_HOP_HEADERS:
                            continue
                        self.send_header(hk, hv)
                    self.send_header("Content-Length", str(len(resp_bytes)))
                    self.send_header("X-Shadow-Request-Id", shadow_req_id)
                    if cacheable:
                        self.send_header("X-Shadow-Cache", "MISS")
                    self.send_header("X-Shadow-Cost-Usd", f"{actual_cost:.6f}")
                    if saved_usd > 0:
                        self.send_header("X-Shadow-Saved-Usd", f"{saved_usd:.6f}")
                    if opt_tag:
                        self.send_header("X-Shadow-Optimized", opt_tag)
                    if executed_model and executed_model != report.model:
                        self.send_header("X-Shadow-Original-Model", report.model or "")
                        self.send_header("X-Shadow-Executed-Model", executed_model)
                    if privacy_res.has_leaks:
                        priv_label = "redacted" if privacy_res.redacted else "detected"
                        self.send_header(
                            "X-Shadow-Privacy",
                            f"{priv_label} ({','.join(privacy_res.summary_labels())})",
                        )
                    self.send_header("X-Shadow-Baseline-Z", f"{report.baseline_z_score:.2f}")
                    self.send_header("X-Shadow-Efficiency-Score", str(report.prompt_efficiency_score))
                    if warning_header:
                        self.send_header("X-Shadow-Warning", warning_header)
                    self.end_headers()
                    self.wfile.write(resp_bytes)

                if is_sse:
                    actual_cost = (
                        compute_cost_usd(
                            is_llm=report.is_llm,
                            provider=provider,
                            path=upstream_path,
                            model=executed_model,
                            input_tokens=in_tok,
                            output_tokens=out_tok,
                            cached_tokens=cached_tok,
                            payload_bytes=len(forward_raw_body),
                        )
                        if status_code < 500 and status_code != 429
                        else 0.0
                    )
                    baseline_cost = (
                        compute_cost_usd(
                            is_llm=report.is_llm,
                            provider=provider,
                            path=upstream_path,
                            model=report.model,
                            input_tokens=max(in_tok, report.estimated_input_tokens),
                            output_tokens=out_tok,
                            cached_tokens=cached_tok,
                            payload_bytes=len(raw_body),
                        )
                        if status_code < 500 and status_code != 429
                        else 0.0
                    )
                    if opt_tag and status_code < 400:
                        saved_usd = max(0.0, round(baseline_cost - actual_cost, 6))

                latency_ms = (time.perf_counter() - start_ts) * 1000.0
                proj_hr, proj_day = runtime.detector.record_completion(
                    caller=caller,
                    provider=provider,
                    normalized_path=report.normalized_path,
                    status_code=status_code,
                    cost_usd=actual_cost,
                )
                report.projected_hourly_burn_usd = proj_hr
                report.projected_daily_burn_usd = proj_day
                runtime.alerts.process_report(report)

                call_record = {
                    "ts": time.time(),
                    "caller": caller,
                    "environment": environment,
                    "provider": provider,
                    "method": self.command,
                    "path": upstream_path,
                    "normalized_path": report.normalized_path,
                    "model": executed_model,
                    "original_model": report.model,
                    "is_llm": report.is_llm,
                    "status_code": status_code,
                    "latency_ms": latency_ms,
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "cached_tokens": cached_tok,
                    "system_tokens": token_analysis["system_tokens"],
                    "history_tokens": token_analysis["history_tokens"],
                    "tools_tokens": token_analysis["tools_tokens"],
                    "cost_usd": actual_cost,
                    "saved_usd": saved_usd,
                    "avoided_usd": 0.0,
                    "estimated_waste_usd": sum(f.estimated_waste_usd for f in report.findings),
                    "efficiency_score": report.prompt_efficiency_score,
                    "cache_hit": False,
                    "cache_match_type": "miss",
                    "cache_similarity": 0.0,
                    "baseline_z_score": report.baseline_z_score,
                    "privacy_findings": privacy_res.summary_labels(),
                    "privacy_redacted": privacy_res.redacted,
                    "optimization_applied": opt_tag,
                    "blocked": False,
                    "block_reason": None,
                    "fingerprint": report.fingerprint,
                    "max_severity": report.max_severity(),
                    "findings": [f.to_dict() for f in report.findings],
                    "prompt_preview": safe_preview if runtime.config.store_prompt_preview else "",
                    "headers": redact_headers(req_headers),
                }
                call_id = runtime.store.record_call(call_record)
                call_record["id"] = call_id
                runtime.broadcaster.publish("call", call_record)

            except (socket.timeout, http.client.HTTPException, OSError) as exc:
                self._send_json(
                    502,
                    {
                        "error": {
                            "type": "shadow_upstream_error",
                            "message": f"Failed to reach upstream {target_base}: {exc}",
                        }
                    },
                )
            finally:
                if conn is not None:
                    conn.close()

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if self._handle_management_get(parsed.path, parse_qs(parsed.query)):
                return
            self._forward_and_monitor()

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if self._handle_management_post(parsed.path):
                return
            self._forward_and_monitor()

        def do_PUT(self) -> None:
            self._forward_and_monitor()

        def do_DELETE(self) -> None:
            self._forward_and_monitor()

        def do_PATCH(self) -> None:
            self._forward_and_monitor()

    return ShadowProxyHandler
