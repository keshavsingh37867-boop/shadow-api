"""Thread-safe SQLite telemetry and alert persistence for Shadow API."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any


def _csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula-injection prefixes on exported text cells."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


class TelemetryStore:
    """SQLite-backed store for API call telemetry, anomaly alerts, and webhook logs."""

    def __init__(self, db_path: str = "data/shadow_api.db") -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS api_calls (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    day_utc TEXT NOT NULL,
                    caller TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    normalized_path TEXT NOT NULL,
                    model TEXT,
                    original_model TEXT,
                    is_llm INTEGER NOT NULL,
                    status_code INTEGER NOT NULL,
                    latency_ms REAL NOT NULL,
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    cached_tokens INTEGER NOT NULL DEFAULT 0,
                    system_tokens INTEGER NOT NULL DEFAULT 0,
                    history_tokens INTEGER NOT NULL DEFAULT 0,
                    tools_tokens INTEGER NOT NULL DEFAULT 0,
                    cost_usd REAL NOT NULL DEFAULT 0.0,
                    saved_usd REAL NOT NULL DEFAULT 0.0,
                    avoided_usd REAL NOT NULL DEFAULT 0.0,
                    estimated_waste_usd REAL NOT NULL DEFAULT 0.0,
                    efficiency_score INTEGER NOT NULL DEFAULT 100,
                    cache_hit INTEGER NOT NULL DEFAULT 0,
                    optimization_applied TEXT NOT NULL DEFAULT '',
                    blocked INTEGER NOT NULL DEFAULT 0,
                    block_reason TEXT,
                    fingerprint TEXT NOT NULL,
                    max_severity TEXT NOT NULL DEFAULT 'none',
                    findings_json TEXT NOT NULL DEFAULT '[]',
                    prompt_preview TEXT NOT NULL DEFAULT '',
                    headers_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_calls_ts ON api_calls(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_calls_day ON api_calls(day_utc);
                CREATE INDEX IF NOT EXISTS idx_calls_caller ON api_calls(caller);

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    rule_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    caller TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    recommendation TEXT NOT NULL,
                    suggested_fix_snippet TEXT NOT NULL DEFAULT '',
                    estimated_waste_usd REAL NOT NULL DEFAULT 0.0,
                    estimated_monthly_savings_usd REAL NOT NULL DEFAULT 0.0,
                    status TEXT NOT NULL DEFAULT 'open',
                    occurrences INTEGER NOT NULL DEFAULT 1,
                    last_seen_ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(last_seen_ts DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);

                CREATE TABLE IF NOT EXISTS webhook_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    alert_id INTEGER,
                    channel TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    delivered INTEGER NOT NULL DEFAULT 0,
                    http_status INTEGER,
                    error_text TEXT DEFAULT '',
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_webhooks_ts ON webhook_logs(ts DESC);

                CREATE TABLE IF NOT EXISTS service_budgets (
                    caller TEXT PRIMARY KEY,
                    daily_budget_usd REAL NOT NULL,
                    updated_ts REAL NOT NULL
                );
                """
            )
            # Safe forward migration for pre-existing SQLite DB files
            existing_cols = {
                row["name"]
                for row in self._conn.execute("PRAGMA table_info(api_calls)").fetchall()
            }
            migrations = {
                "original_model": "TEXT",
                "saved_usd": "REAL NOT NULL DEFAULT 0.0",
                "avoided_usd": "REAL NOT NULL DEFAULT 0.0",
                "cache_hit": "INTEGER NOT NULL DEFAULT 0",
                "optimization_applied": "TEXT NOT NULL DEFAULT ''",
                "cache_match_type": "TEXT NOT NULL DEFAULT 'miss'",
                "cache_similarity": "REAL NOT NULL DEFAULT 0.0",
                "baseline_z_score": "REAL NOT NULL DEFAULT 0.0",
                "privacy_findings_json": "TEXT NOT NULL DEFAULT '[]'",
                "privacy_redacted": "INTEGER NOT NULL DEFAULT 0",
            }
            for col_name, col_def in migrations.items():
                if col_name not in existing_cols:
                    self._conn.execute(f"ALTER TABLE api_calls ADD COLUMN {col_name} {col_def}")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def clear_all(self) -> None:
        """Delete all stored calls, alerts, and webhook logs for a clean demo reset."""
        with self._lock:
            self._conn.executescript(
                "DELETE FROM api_calls; DELETE FROM alerts; DELETE FROM webhook_logs;"
            )
            self._conn.commit()

    def record_call(self, record: dict[str, Any]) -> int:
        """Persist a completed or blocked proxied API call."""
        ts = float(record.get("ts") or time.time())
        day_utc = time.strftime("%Y-%m-%d", time.gmtime(ts))
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO api_calls (
                    ts, day_utc, caller, environment, provider, method, path,
                    normalized_path, model, original_model, is_llm, status_code, latency_ms,
                    input_tokens, output_tokens, cached_tokens, system_tokens,
                    history_tokens, tools_tokens, cost_usd, saved_usd, avoided_usd,
                    estimated_waste_usd, efficiency_score, cache_hit, cache_match_type,
                    cache_similarity, baseline_z_score, privacy_findings_json,
                    privacy_redacted, optimization_applied,
                    blocked, block_reason, fingerprint, max_severity, findings_json,
                    prompt_preview, headers_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    day_utc,
                    record["caller"],
                    record.get("environment", "dev"),
                    record["provider"],
                    record["method"],
                    record["path"],
                    record["normalized_path"],
                    record.get("model"),
                    record.get("original_model"),
                    1 if record.get("is_llm") else 0,
                    int(record["status_code"]),
                    round(float(record.get("latency_ms", 0.0)), 2),
                    int(record.get("input_tokens", 0)),
                    int(record.get("output_tokens", 0)),
                    int(record.get("cached_tokens", 0)),
                    int(record.get("system_tokens", 0)),
                    int(record.get("history_tokens", 0)),
                    int(record.get("tools_tokens", 0)),
                    float(record.get("cost_usd", 0.0)),
                    float(record.get("saved_usd", 0.0)),
                    float(record.get("avoided_usd", 0.0)),
                    float(record.get("estimated_waste_usd", 0.0)),
                    int(record.get("efficiency_score", 100)),
                    1 if record.get("cache_hit") else 0,
                    str(record.get("cache_match_type") or "miss"),
                    round(float(record.get("cache_similarity", 0.0)), 3),
                    round(float(record.get("baseline_z_score", 0.0)), 2),
                    json.dumps(record.get("privacy_findings", [])),
                    1 if record.get("privacy_redacted") else 0,
                    str(record.get("optimization_applied") or ""),
                    1 if record.get("blocked") else 0,
                    record.get("block_reason"),
                    record["fingerprint"],
                    record.get("max_severity", "none"),
                    json.dumps(record.get("findings", [])),
                    record.get("prompt_preview", ""),
                    json.dumps(record.get("headers", {})),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_today_spend_usd(self) -> tuple[str, float]:
        """Return (today_utc, cumulative_spend_usd)."""
        today = time.strftime("%Y-%m-%d", time.gmtime())
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(cost_usd), 0.0) AS total FROM api_calls WHERE day_utc = ? AND blocked = 0",
                (today,),
            ).fetchone()
            return today, float(row["total"] if row else 0.0)

    def get_today_spend_by_caller(self) -> dict[str, float]:
        """Return today's cumulative spend grouped by service caller."""
        today = time.strftime("%Y-%m-%d", time.gmtime())
        with self._lock:
            rows = self._conn.execute(
                "SELECT caller, COALESCE(SUM(cost_usd), 0.0) AS total FROM api_calls WHERE day_utc = ? AND blocked = 0 GROUP BY caller",
                (today,),
            ).fetchall()
            return {str(r["caller"]): float(r["total"]) for r in rows}

    def get_service_budgets(self) -> dict[str, float]:
        """Return configured per-service daily USD budget caps."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT caller, daily_budget_usd FROM service_budgets ORDER BY caller"
            ).fetchall()
            return {str(r["caller"]): float(r["daily_budget_usd"]) for r in rows}

    def set_service_budget(self, caller: str, daily_budget_usd: float | None) -> None:
        """Persist or clear a daily USD budget cap for a caller service."""
        with self._lock:
            if daily_budget_usd is None or daily_budget_usd <= 0:
                self._conn.execute("DELETE FROM service_budgets WHERE caller = ?", (caller,))
            else:
                self._conn.execute(
                    """
                    INSERT INTO service_budgets (caller, daily_budget_usd, updated_ts)
                    VALUES (?, ?, ?)
                    ON CONFLICT(caller) DO UPDATE SET
                        daily_budget_usd = excluded.daily_budget_usd,
                        updated_ts = excluded.updated_ts
                    """,
                    (caller, float(daily_budget_usd), time.time()),
                )
            self._conn.commit()

    def upsert_alert(self, alert: dict[str, Any], cooldown_seconds: int) -> tuple[int, bool]:
        """Insert an alert or increment an existing open alert inside its cooldown window.

        Returns (alert_id, is_new_notification_worthy).
        """
        ts = float(alert.get("ts") or time.time())
        with self._lock:
            existing = self._conn.execute(
                """
                SELECT id, occurrences, last_seen_ts, estimated_waste_usd
                FROM alerts
                WHERE status = 'open'
                  AND rule_id = ?
                  AND caller = ?
                  AND fingerprint = ?
                ORDER BY last_seen_ts DESC
                LIMIT 1
                """,
                (alert["rule_id"], alert["caller"], alert["fingerprint"]),
            ).fetchone()

            if existing is not None:
                alert_id = int(existing["id"])
                new_occ = int(existing["occurrences"]) + 1
                new_waste = float(existing["estimated_waste_usd"]) + float(
                    alert.get("estimated_waste_usd", 0.0)
                )
                notify = (ts - float(existing["last_seen_ts"])) >= cooldown_seconds
                self._conn.execute(
                    """
                    UPDATE alerts
                    SET occurrences = ?,
                        last_seen_ts = ?,
                        estimated_waste_usd = ?,
                        estimated_monthly_savings_usd = MAX(estimated_monthly_savings_usd, ?),
                        summary = ?,
                        severity = ?
                    WHERE id = ?
                    """,
                    (
                        new_occ,
                        ts,
                        round(new_waste, 5),
                        float(alert.get("estimated_monthly_savings_usd", 0.0)),
                        alert["summary"],
                        alert["severity"],
                        alert_id,
                    ),
                )
                self._conn.commit()
                return alert_id, notify

            cur = self._conn.execute(
                """
                INSERT INTO alerts (
                    ts, rule_id, category, severity, caller, provider, endpoint,
                    fingerprint, title, summary, recommendation, suggested_fix_snippet,
                    estimated_waste_usd, estimated_monthly_savings_usd,
                    status, occurrences, last_seen_ts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', 1, ?)
                """,
                (
                    ts,
                    alert["rule_id"],
                    alert["category"],
                    alert["severity"],
                    alert["caller"],
                    alert["provider"],
                    alert["endpoint"],
                    alert["fingerprint"],
                    alert["title"],
                    alert["summary"],
                    alert["recommendation"],
                    alert.get("suggested_fix_snippet", ""),
                    float(alert.get("estimated_waste_usd", 0.0)),
                    float(alert.get("estimated_monthly_savings_usd", 0.0)),
                    ts,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid), True

    def update_alert_status(self, alert_id: int, status: str) -> bool:
        if status not in {"open", "acknowledged", "resolved"}:
            return False
        with self._lock:
            cur = self._conn.execute(
                "UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id)
            )
            self._conn.commit()
            return cur.rowcount > 0

    def record_webhook_log(
        self,
        *,
        alert_id: int | None,
        channel: str,
        target_url: str,
        delivered: bool,
        http_status: int | None,
        error_text: str,
        payload: dict[str, Any],
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO webhook_logs (
                    ts, alert_id, channel, target_url, delivered, http_status, error_text, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    alert_id,
                    channel,
                    target_url,
                    1 if delivered else 0,
                    http_status,
                    error_text,
                    json.dumps(payload),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_recent_calls(self, limit: int = 80, caller: str | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(500, limit))
        with self._lock:
            if caller:
                rows = self._conn.execute(
                    "SELECT * FROM api_calls WHERE caller = ? ORDER BY ts DESC LIMIT ?",
                    (caller, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM api_calls ORDER BY ts DESC LIMIT ?", (limit,)
                ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["findings"] = json.loads(item.pop("findings_json", "[]"))
            item["headers"] = json.loads(item.pop("headers_json", "{}"))
            item["privacy_findings"] = json.loads(item.pop("privacy_findings_json", "[]"))
            item["is_llm"] = bool(item["is_llm"])
            item["blocked"] = bool(item["blocked"])
            item["cache_hit"] = bool(item.get("cache_hit"))
            item["privacy_redacted"] = bool(item.get("privacy_redacted"))
            results.append(item)
        return results

    def get_alerts(self, status: str | None = None, limit: int = 60) -> list[dict[str, Any]]:
        limit = max(1, min(200, limit))
        with self._lock:
            if status and status != "all":
                rows = self._conn.execute(
                    "SELECT * FROM alerts WHERE status = ? ORDER BY last_seen_ts DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM alerts ORDER BY last_seen_ts DESC LIMIT ?", (limit,)
                ).fetchall()
        return [dict(r) for r in rows]

    def get_webhook_logs(self, limit: int = 30) -> list[dict[str, Any]]:
        limit = max(1, min(100, limit))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM webhook_logs ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["delivered"] = bool(d["delivered"])
            d["payload"] = json.loads(d.pop("payload_json", "{}"))
            out.append(d)
        return out

    def get_dashboard_summary(self, window_minutes: int = 60) -> dict[str, Any]:
        """Compute KPI summary, spend timeseries, caller breakdown, and prompt waste hotspots."""
        now = time.time()
        cutoff = now - window_minutes * 60
        cutoff_1m = now - 60.0
        cutoff_5m = now - 300.0
        today_utc = time.strftime("%Y-%m-%d", time.gmtime(now))

        with self._lock:
            totals = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_calls,
                    COALESCE(SUM(CASE WHEN blocked = 0 THEN cost_usd ELSE 0 END), 0.0) AS window_spend_usd,
                    COALESCE(SUM(saved_usd), 0.0) AS window_saved_usd,
                    COALESCE(SUM(avoided_usd), 0.0) AS window_avoided_usd,
                    COALESCE(SUM(cache_hit), 0) AS cache_hits,
                    COALESCE(SUM(CASE WHEN cache_match_type = 'semantic' THEN 1 ELSE 0 END), 0) AS semantic_cache_hits,
                    COALESCE(SUM(privacy_redacted), 0) AS privacy_redactions,
                    COALESCE(SUM(CASE WHEN optimization_applied != '' THEN 1 ELSE 0 END), 0) AS optimized_calls,
                    COALESCE(SUM(CASE WHEN blocked = 1 THEN 1 ELSE 0 END), 0) AS blocked_calls,
                    COALESCE(SUM(estimated_waste_usd), 0.0) AS estimated_waste_usd,
                    COALESCE(AVG(CASE WHEN is_llm = 1 THEN efficiency_score END), 100.0) AS avg_efficiency_score,
                    COALESCE(SUM(input_tokens + output_tokens), 0) AS total_tokens,
                    COALESCE(AVG(latency_ms), 0.0) AS avg_latency_ms
                FROM api_calls
                WHERE ts >= ?
                """,
                (cutoff,),
            ).fetchone()

            today_row = self._conn.execute(
                """
                SELECT
                    COALESCE(SUM(CASE WHEN blocked = 0 THEN cost_usd ELSE 0 END), 0.0) AS spend,
                    COALESCE(SUM(saved_usd + avoided_usd), 0.0) AS saved_total
                FROM api_calls WHERE day_utc = ?
                """,
                (today_utc,),
            ).fetchone()

            burn_rows = self._conn.execute(
                """
                SELECT
                    COALESCE(SUM(CASE WHEN ts >= ? AND blocked = 0 THEN cost_usd ELSE 0 END), 0.0) AS spend_1m,
                    COALESCE(SUM(CASE WHEN ts >= ? AND blocked = 0 THEN cost_usd ELSE 0 END), 0.0) AS spend_5m
                FROM api_calls
                WHERE ts >= ?
                """,
                (cutoff_1m, cutoff_5m, cutoff_5m),
            ).fetchone()

            open_alerts_row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS open_count,
                    COALESCE(SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END), 0) AS critical_count,
                    COALESCE(SUM(estimated_monthly_savings_usd), 0.0) AS potential_monthly_savings_usd
                FROM alerts
                WHERE status = 'open'
                """
            ).fetchone()

            callers = self._conn.execute(
                """
                SELECT
                    caller,
                    COUNT(*) AS calls,
                    COALESCE(SUM(CASE WHEN blocked = 0 THEN cost_usd ELSE 0 END), 0.0) AS spend_usd,
                    COALESCE(SUM(saved_usd + avoided_usd), 0.0) AS saved_usd,
                    COALESCE(SUM(estimated_waste_usd), 0.0) AS waste_usd,
                    COALESCE(SUM(blocked), 0) AS blocked_count,
                    COALESCE(AVG(CASE WHEN is_llm = 1 THEN efficiency_score END), 100.0) AS avg_efficiency
                FROM api_calls
                WHERE ts >= ?
                GROUP BY caller
                ORDER BY spend_usd DESC, calls DESC
                LIMIT 10
                """,
                (cutoff,),
            ).fetchall()

            providers = self._conn.execute(
                """
                SELECT
                    provider,
                    COALESCE(model, normalized_path) AS target,
                    COUNT(*) AS calls,
                    COALESCE(SUM(CASE WHEN blocked = 0 THEN cost_usd ELSE 0 END), 0.0) AS spend_usd,
                    COALESCE(SUM(input_tokens), 0) AS input_tokens,
                    COALESCE(SUM(output_tokens), 0) AS output_tokens
                FROM api_calls
                WHERE ts >= ?
                GROUP BY provider, target
                ORDER BY spend_usd DESC, calls DESC
                LIMIT 10
                """,
                (cutoff,),
            ).fetchall()

            # Build 20-bucket timeline over the last 10 minutes (30s buckets) for live burn chart
            bucket_seconds = 30
            bucket_count = 20
            timeline_start = now - bucket_seconds * bucket_count
            timeline_rows = self._conn.execute(
                """
                SELECT
                    CAST((ts - ?) / ? AS INTEGER) AS bucket_idx,
                    COUNT(*) AS calls,
                    COALESCE(SUM(CASE WHEN blocked = 0 THEN cost_usd ELSE 0 END), 0.0) AS spend_usd,
                    COALESCE(SUM(saved_usd + avoided_usd), 0.0) AS saved_usd,
                    COALESCE(SUM(blocked), 0) AS blocked_calls,
                    COALESCE(SUM(CASE WHEN max_severity IN ('high', 'critical') THEN 1 ELSE 0 END), 0) AS anomalous_calls
                FROM api_calls
                WHERE ts >= ?
                GROUP BY bucket_idx
                """,
                (timeline_start, bucket_seconds, timeline_start),
            ).fetchall()

        bucket_map = {int(r["bucket_idx"]): dict(r) for r in timeline_rows}
        timeline = []
        for idx in range(bucket_count):
            b_ts = timeline_start + idx * bucket_seconds
            row = bucket_map.get(idx, {})
            timeline.append(
                {
                    "ts": b_ts,
                    "label": time.strftime("%H:%M:%S", time.localtime(b_ts)),
                    "calls": int(row.get("calls", 0)),
                    "spend_usd": round(float(row.get("spend_usd", 0.0)), 5),
                    "saved_usd": round(float(row.get("saved_usd", 0.0)), 5),
                    "blocked_calls": int(row.get("blocked_calls", 0)),
                    "anomalous_calls": int(row.get("anomalous_calls", 0)),
                }
            )

        spend_1m = float(burn_rows["spend_1m"] if burn_rows else 0.0)
        spend_5m = float(burn_rows["spend_5m"] if burn_rows else 0.0)
        projected_hourly = round(max(spend_1m * 60.0, spend_5m * 12.0), 4)
        total_calls = int(totals["total_calls"])
        cache_hits = int(totals["cache_hits"])
        window_saved = float(totals["window_saved_usd"])
        window_avoided = float(totals["window_avoided_usd"])

        return {
            "total_calls": total_calls,
            "window_spend_usd": round(float(totals["window_spend_usd"]), 5),
            "window_saved_usd": round(window_saved, 5),
            "window_avoided_usd": round(window_avoided, 5),
            "total_saved_usd": round(window_saved + window_avoided, 5),
            "today_spend_usd": round(float(today_row["spend"]), 5),
            "today_saved_usd": round(float(today_row["saved_total"]), 5),
            "cache_hits": cache_hits,
            "semantic_cache_hits": int(totals["semantic_cache_hits"]),
            "privacy_redactions": int(totals["privacy_redactions"]),
            "cache_hit_rate": round((cache_hits / total_calls) * 100.0, 1) if total_calls > 0 else 0.0,
            "optimized_calls": int(totals["optimized_calls"]),
            "projected_hourly_usd": projected_hourly,
            "projected_daily_usd": round(projected_hourly * 24.0, 2),
            "blocked_calls": int(totals["blocked_calls"]),
            "estimated_waste_usd": round(float(totals["estimated_waste_usd"]), 5),
            "avg_efficiency_score": round(float(totals["avg_efficiency_score"]), 1),
            "total_tokens": int(totals["total_tokens"]),
            "avg_latency_ms": round(float(totals["avg_latency_ms"]), 1),
            "open_alerts": int(open_alerts_row["open_count"]),
            "critical_alerts": int(open_alerts_row["critical_count"]),
            "potential_monthly_savings_usd": round(
                float(open_alerts_row["potential_monthly_savings_usd"]), 2
            ),
            "top_callers": [dict(c) for c in callers],
            "top_targets": [dict(p) for p in providers],
            "timeline": timeline,
        }

    def export_calls_csv(self, limit: int = 1000) -> str:
        """Export sanitized recent calls as RFC-4180 CSV with formula-injection protection."""
        calls = self.get_recent_calls(limit=limit)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "timestamp_utc",
                "caller",
                "environment",
                "provider",
                "method",
                "path",
                "original_model",
                "executed_model",
                "status_code",
                "latency_ms",
                "input_tokens",
                "output_tokens",
                "cost_usd",
                "saved_usd",
                "avoided_usd",
                "cache_hit",
                "cache_match_type",
                "baseline_z_score",
                "privacy_redacted",
                "optimization_applied",
                "blocked",
                "block_reason",
                "efficiency_score",
            ]
        )
        for c in calls:
            writer.writerow(
                [
                    c["id"],
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(c["ts"])),
                    _csv_safe(c["caller"]),
                    _csv_safe(c["environment"]),
                    _csv_safe(c["provider"]),
                    _csv_safe(c["method"]),
                    _csv_safe(c["path"]),
                    _csv_safe(c.get("original_model") or c.get("model") or ""),
                    _csv_safe(c.get("model") or ""),
                    c["status_code"],
                    c["latency_ms"],
                    c["input_tokens"],
                    c["output_tokens"],
                    c["cost_usd"],
                    c.get("saved_usd", 0.0),
                    c.get("avoided_usd", 0.0),
                    int(bool(c.get("cache_hit"))),
                    _csv_safe(c.get("cache_match_type", "miss")),
                    c.get("baseline_z_score", 0.0),
                    int(bool(c.get("privacy_redacted"))),
                    _csv_safe(c.get("optimization_applied", "")),
                    int(bool(c["blocked"])),
                    _csv_safe(c.get("block_reason") or ""),
                    c["efficiency_score"],
                ]
            )
        return buf.getvalue()
