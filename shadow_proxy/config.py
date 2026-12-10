"""Configuration management for Shadow API proxy."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


DEFAULT_UPSTREAMS: dict[str, str] = {
    "openai": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
    "gemini": "https://generativelanguage.googleapis.com",
    "stripe": "https://api.stripe.com",
    "maps": "https://maps.googleapis.com",
    "twilio": "https://api.twilio.com",
    "serper": "https://google.serper.dev",
}


@dataclass
class DetectionThresholds:
    """Tunable thresholds for rogue-loop, prompt-bloat, and bill-spike detection."""

    # Rogue loop & velocity rules
    loop_window_seconds: int = 15
    loop_repeat_threshold: int = 5
    velocity_window_seconds: int = 60
    velocity_call_threshold: int = 25
    retry_storm_window_seconds: int = 30
    retry_storm_threshold: int = 4

    # Prompt optimization rules
    system_prompt_bloat_tokens: int = 1800
    history_turn_threshold: int = 14
    history_token_threshold: int = 3500
    overprovision_max_input_tokens: int = 180
    overprovision_max_output_tokens: int = 250
    unbounded_max_tokens_warn: int = 8192
    tool_schema_ratio_threshold: float = 0.65
    tool_schema_min_tokens: int = 1000

    # Budget & bill-spike rules (USD)
    single_call_cost_warn_usd: float = 0.15
    hourly_burn_warn_usd: float = 5.0
    hourly_burn_critical_usd: float = 15.0
    daily_budget_usd: float = 50.0
    alert_cooldown_seconds: int = 20

    # Adaptive baseline Z-score spike detection
    baseline_slice_seconds: int = 10
    baseline_min_slices: int = 4
    baseline_zscore_threshold: float = 3.0
    baseline_min_calls_in_slice: int = 5


@dataclass
class ProxyConfig:
    """Top-level runtime configuration for Shadow API."""

    host: str = "127.0.0.1"
    port: int = 8787
    mock_port: int = 8788
    start_mock_upstream: bool = True
    default_mock_mode: bool = False
    db_path: str = "data/shadow_api.db"

    # Protection mode: "audit" (record only), "alert" (headers + webhooks), "enforce" (429 circuit breaker)
    mode: str = "alert"
    emergency_kill_switch: bool = False

    # Active Cost-Saving Engine toggles (inactive in read-only "audit" mode)
    auto_cache_enabled: bool = True
    semantic_cache_enabled: bool = True
    semantic_similarity_threshold: float = 0.85
    cache_ttl_seconds: int = 300
    auto_downgrade_enabled: bool = True
    auto_cap_tokens_enabled: bool = True
    auto_trim_history_enabled: bool = False
    default_safe_max_tokens: int = 1024

    # Privacy / Secret Leak Guard ("off", "alert", "redact")
    pii_guard_mode: str = "redact"

    # Per-service daily USD budget caps
    service_budgets: dict[str, float] = field(default_factory=dict)

    # Optional real webhook URL (Slack / Discord / PagerDuty / generic JSON POST)
    webhook_url: str = ""
    webhook_format: str = "slack"  # "slack", "discord", "generic"

    # Upstream target mappings and SSRF allowlist
    upstreams: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_UPSTREAMS))
    allow_custom_targets: bool = True
    allowed_custom_hosts: list[str] = field(
        default_factory=lambda: ["127.0.0.1", "localhost"]
    )
    request_timeout_seconds: float = 60.0
    store_prompt_preview: bool = True
    prompt_preview_chars: int = 1400

    thresholds: DetectionThresholds = field(default_factory=DetectionThresholds)

    def to_dict(self) -> dict[str, Any]:
        """Serialize config into a JSON-compatible dictionary."""
        return asdict(self)

    def update_from_dict(self, payload: dict[str, Any]) -> None:
        """Apply partial live updates from API or config file."""
        if "mode" in payload and payload["mode"] in {"audit", "alert", "enforce"}:
            self.mode = payload["mode"]
        if "default_mock_mode" in payload:
            self.default_mock_mode = bool(payload["default_mock_mode"])
        if "webhook_url" in payload:
            self.webhook_url = str(payload["webhook_url"]).strip()
        if "webhook_format" in payload and payload["webhook_format"] in {
            "slack",
            "discord",
            "generic",
        }:
            self.webhook_format = payload["webhook_format"]
        if "store_prompt_preview" in payload:
            self.store_prompt_preview = bool(payload["store_prompt_preview"])
        if "emergency_kill_switch" in payload:
            self.emergency_kill_switch = bool(payload["emergency_kill_switch"])
        for bool_field in (
            "auto_cache_enabled",
            "semantic_cache_enabled",
            "auto_downgrade_enabled",
            "auto_cap_tokens_enabled",
            "auto_trim_history_enabled",
        ):
            if bool_field in payload:
                setattr(self, bool_field, bool(payload[bool_field]))
        if "semantic_similarity_threshold" in payload:
            self.semantic_similarity_threshold = max(0.5, min(0.99, float(payload["semantic_similarity_threshold"])))
        if "pii_guard_mode" in payload and payload["pii_guard_mode"] in {"off", "alert", "redact"}:
            self.pii_guard_mode = payload["pii_guard_mode"]
        if isinstance(payload.get("service_budgets"), dict):
            self.service_budgets = {
                str(k): max(0.0, float(v))
                for k, v in payload["service_budgets"].items()
                if float(v) > 0
            }
        if "cache_ttl_seconds" in payload:
            self.cache_ttl_seconds = max(5, min(86400, int(payload["cache_ttl_seconds"])))
        if "default_safe_max_tokens" in payload:
            self.default_safe_max_tokens = max(64, min(32768, int(payload["default_safe_max_tokens"])))

        thresholds_raw = payload.get("thresholds")
        if isinstance(thresholds_raw, dict):
            for key, val in thresholds_raw.items():
                if hasattr(self.thresholds, key):
                    current = getattr(self.thresholds, key)
                    if isinstance(current, bool):
                        setattr(self.thresholds, key, bool(val))
                    elif isinstance(current, int):
                        setattr(self.thresholds, key, max(1, int(val)))
                    elif isinstance(current, float):
                        setattr(self.thresholds, key, max(0.0, float(val)))


def load_config(config_path: str | None = None) -> ProxyConfig:
    """Load configuration from defaults, optional JSON file, and environment overrides."""
    cfg = ProxyConfig()

    candidate = config_path or os.environ.get("SHADOW_CONFIG", "")
    if candidate:
        path = Path(candidate)
        if path.is_file():
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                cfg.update_from_dict(raw)
                for key in (
                    "host",
                    "port",
                    "mock_port",
                    "start_mock_upstream",
                    "db_path",
                    "allow_custom_targets",
                ):
                    if key in raw:
                        setattr(cfg, key, raw[key])
                if isinstance(raw.get("upstreams"), dict):
                    cfg.upstreams.update(
                        {str(k): str(v) for k, v in raw["upstreams"].items()}
                    )
                if isinstance(raw.get("allowed_custom_hosts"), list):
                    cfg.allowed_custom_hosts = [
                        str(h) for h in raw["allowed_custom_hosts"]
                    ]

    # Environment overrides
    if env_host := os.environ.get("SHADOW_HOST"):
        cfg.host = env_host
    if env_port := os.environ.get("SHADOW_PORT"):
        cfg.port = int(env_port)
    if env_mock_port := os.environ.get("SHADOW_MOCK_PORT"):
        cfg.mock_port = int(env_mock_port)
    if env_db := os.environ.get("SHADOW_DB_PATH"):
        cfg.db_path = env_db
    if env_mode := os.environ.get("SHADOW_MODE"):
        if env_mode in {"audit", "alert", "enforce"}:
            cfg.mode = env_mode
    if env_webhook := os.environ.get("SHADOW_WEBHOOK_URL"):
        cfg.webhook_url = env_webhook.strip()
    if env_mock := os.environ.get("SHADOW_DEFAULT_MOCK"):
        cfg.default_mock_mode = env_mock.lower() in {"1", "true", "yes"}
    if env_cache := os.environ.get("SHADOW_AUTO_CACHE"):
        cfg.auto_cache_enabled = env_cache.lower() in {"1", "true", "yes"}
    if env_down := os.environ.get("SHADOW_AUTO_DOWNGRADE"):
        cfg.auto_downgrade_enabled = env_down.lower() in {"1", "true", "yes"}

    return cfg
