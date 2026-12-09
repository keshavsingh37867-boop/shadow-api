"""CLI entrypoint for running Shadow API proxy (`python3 -m shadow_proxy`)."""

from __future__ import annotations

import argparse
import sys

from shadow_proxy.config import load_config
from shadow_proxy.proxy_server import ShadowProxyRuntime


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="shadow_proxy",
        description="Shadow API — Lightweight proxy that catches rogue loops & prompt bloat before bills spike.",
    )
    parser.add_argument("--config", help="Path to JSON configuration file", default=None)
    parser.add_argument("--host", help="Bind host (default 127.0.0.1)", default=None)
    parser.add_argument("--port", type=int, help="Proxy + dashboard port (default 8787)", default=None)
    parser.add_argument("--mock-port", type=int, help="Mock upstream port (default 8788)", default=None)
    parser.add_argument(
        "--mode",
        choices=["audit", "alert", "enforce"],
        help="Protection mode: audit, alert, or enforce (429 circuit breaker)",
        default=None,
    )
    parser.add_argument(
        "--default-mock",
        action="store_true",
        help="Route all provider aliases to the built-in mock upstream by default",
    )
    parser.add_argument(
        "--no-mock",
        action="store_true",
        help="Disable the built-in mock upstream server",
    )
    parser.add_argument("--webhook-url", help="Slack/Discord/generic webhook URL for alerts", default=None)
    parser.add_argument("--db", help="SQLite DB file path (default data/shadow_api.db)", default=None)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    cfg = load_config(args.config)
    if args.host:
        cfg.host = args.host
    if args.port is not None:
        cfg.port = args.port
    if args.mock_port is not None:
        cfg.mock_port = args.mock_port
    if args.mode:
        cfg.mode = args.mode
    if args.default_mock:
        cfg.default_mock_mode = True
    if args.no_mock:
        cfg.start_mock_upstream = False
    if args.webhook_url:
        cfg.webhook_url = args.webhook_url
    if args.db:
        cfg.db_path = args.db

    runtime = ShadowProxyRuntime(cfg)
    runtime.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
