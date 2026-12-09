"""Built-in realistic Mock Third-Party Provider HTTP Server for zero-key offline testing."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from shadow_proxy.pricing import analyze_llm_request_tokens, estimate_tokens_from_text


class _MockUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Keep terminal quiet unless explicitly debugging
        return

    def _read_body(self) -> tuple[bytes, dict[str, Any] | None]:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b""
        if not raw:
            return raw, None
        try:
            parsed = json.loads(raw.decode("utf-8"))
            return raw, parsed if isinstance(parsed, dict) else None
        except Exception:  # noqa: BLE001
            return raw, None

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_request(self) -> None:
        raw, body_json = self._read_body()

        # Optional deterministic fault injection for retry-storm tests/demos
        forced_status = self.headers.get("X-Mock-Status")
        if forced_status:
            try:
                code = int(forced_status)
                self._send_json(
                    code,
                    {
                        "error": {
                            "message": f"Mock upstream simulated HTTP {code} rate limit / transient error",
                            "type": "rate_limit_error" if code == 429 else "upstream_error",
                        }
                    },
                )
                return
            except ValueError:
                pass

        path = self.path.split("?", 1)[0]

        # 1. OpenAI Chat Completions (supports JSON + SSE streaming)
        if "/v1/chat/completions" in path:
            tokens = analyze_llm_request_tokens("openai", path, body_json)
            model = str((body_json or {}).get("model") or "gpt-4o-mini")
            in_tok = max(12, int(tokens["total_input_tokens"]))
            reply_text = (
                f"Shadow mock response from {model}: processed {in_tok} input tokens cleanly."
            )
            out_tok = max(18, estimate_tokens_from_text(reply_text) + 22)

            if (body_json or {}).get("stream"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                chunks = ["Shadow ", "mock ", "streamed ", f"from {model}."]
                for idx, chunk in enumerate(chunks):
                    frame = {
                        "id": "chatcmpl-shadow-mock",
                        "object": "chat.completion.chunk",
                        "model": model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"content": chunk},
                                "finish_reason": None if idx < len(chunks) - 1 else "stop",
                            }
                        ],
                    }
                    self.wfile.write(f"data: {json.dumps(frame)}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    time.sleep(0.01)
                usage_frame = {
                    "id": "chatcmpl-shadow-mock",
                    "object": "chat.completion.chunk",
                    "model": model,
                    "choices": [],
                    "usage": {
                        "prompt_tokens": in_tok,
                        "completion_tokens": out_tok,
                        "total_tokens": in_tok + out_tok,
                    },
                }
                self.wfile.write(f"data: {json.dumps(usage_frame)}\n\n".encode("utf-8"))
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
                return

            self._send_json(
                200,
                {
                    "id": "chatcmpl-shadow-mock",
                    "object": "chat.completion",
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": reply_text},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": in_tok,
                        "completion_tokens": out_tok,
                        "total_tokens": in_tok + out_tok,
                    },
                },
            )
            return

        # 2. Anthropic Messages API
        if "/v1/messages" in path:
            tokens = analyze_llm_request_tokens("anthropic", path, body_json)
            model = str((body_json or {}).get("model") or "claude-3-7-sonnet")
            in_tok = max(14, int(tokens["total_input_tokens"]))
            reply_text = f"Mock Claude ({model}) response for {in_tok} input tokens."
            out_tok = max(20, estimate_tokens_from_text(reply_text) + 18)
            self._send_json(
                200,
                {
                    "id": "msg_shadow_mock",
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [{"type": "text", "text": reply_text}],
                    "usage": {"input_tokens": in_tok, "output_tokens": out_tok},
                },
            )
            return

        # 3. Gemini generateContent API
        if "generateContent" in path:
            tokens = analyze_llm_request_tokens("gemini", path, body_json)
            in_tok = max(12, int(tokens["total_input_tokens"]))
            out_tok = 42
            self._send_json(
                200,
                {
                    "candidates": [
                        {
                            "content": {
                                "role": "model",
                                "parts": [{"text": "Mock Gemini response generated."}],
                            }
                        }
                    ],
                    "usageMetadata": {
                        "promptTokenCount": in_tok,
                        "candidatesTokenCount": out_tok,
                        "totalTokenCount": in_tok + out_tok,
                    },
                },
            )
            return

        # 4. Cloud / SaaS APIs (Maps, Stripe, Twilio, Serper, generic)
        if "/maps/api/" in path:
            self._send_json(
                200,
                {
                    "status": "OK",
                    "results": [{"name": "Startup HQ", "place_id": "ChIJ_shadow_mock"}],
                },
            )
            return

        if "/v1/" in path:
            self._send_json(
                200,
                {"id": "evt_shadow_mock", "object": "api_result", "bytes_received": len(raw)},
            )
            return

        self._send_json(
            200,
            {
                "ok": True,
                "mock_upstream": True,
                "method": self.command,
                "path": self.path,
                "bytes_received": len(raw),
            },
        )

    def do_GET(self) -> None:
        self._handle_request()

    def do_POST(self) -> None:
        self._handle_request()

    def do_PUT(self) -> None:
        self._handle_request()

    def do_DELETE(self) -> None:
        self._handle_request()


class MockUpstreamServer:
    """Lifecycle wrapper for the built-in mock third-party upstream server."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8788) -> None:
        self.host = host
        self.port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        self._server = ThreadingHTTPServer((self.host, self.port), _MockUpstreamHandler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="shadow-mock-upstream", daemon=True
        )
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
