"""Outbound prompt Secret & PII leak scanner and optional auto-redactor."""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class PrivacyRule:
    """Regex rule describing a sensitive secret or PII pattern."""

    kind: str
    severity: str  # "critical", "high", "warning"
    label: str
    pattern: re.Pattern[str]
    placeholder: str
    luhn_check: bool = False


def _luhn_valid(candidate: str) -> bool:
    """Validate 13-19 digit sequence via Luhn checksum to avoid false positives on IDs."""
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse = digits[::-1]
    for idx, d in enumerate(reverse):
        if idx % 2 == 1:
            doubled = d * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += d
    return total % 10 == 0


PRIVACY_RULES: tuple[PrivacyRule, ...] = (
    PrivacyRule(
        kind="private_key",
        severity="critical",
        label="Private Key Block",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|$)"),
        placeholder="[REDACTED_PRIVATE_KEY]",
    ),
    PrivacyRule(
        kind="aws_access_key",
        severity="critical",
        label="AWS Access Key ID",
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        placeholder="[REDACTED_AWS_KEY]",
    ),
    PrivacyRule(
        kind="api_secret_key",
        severity="critical",
        label="API Secret Token",
        pattern=re.compile(
            r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|rk_live_[A-Za-z0-9]{12,}|pk_live_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
        ),
        placeholder="[REDACTED_API_KEY]",
    ),
    PrivacyRule(
        kind="jwt_token",
        severity="high",
        label="JWT Bearer Token",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        placeholder="[REDACTED_JWT]",
    ),
    PrivacyRule(
        kind="ssn",
        severity="critical",
        label="US SSN",
        pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        placeholder="[REDACTED_SSN]",
    ),
    PrivacyRule(
        kind="credit_card",
        severity="critical",
        label="Payment Card Number",
        pattern=re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
        placeholder="[REDACTED_CARD]",
        luhn_check=True,
    ),
    PrivacyRule(
        kind="email",
        severity="warning",
        label="Email Address",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        placeholder="[REDACTED_EMAIL]",
    ),
)

_PROMPT_FIELDS = {"messages", "system", "systemInstruction", "contents", "prompt", "input"}


def scan_and_scrub_text(text: str, *, redact: bool) -> tuple[str, dict[str, int]]:
    """Scan a text string for secrets/PII; optionally replace matches with placeholders."""
    counts: dict[str, int] = {}
    out = text
    for rule in PRIVACY_RULES:
        def _repl(match: re.Match[str], _rule: PrivacyRule = rule) -> str:
            token = match.group(0)
            if _rule.luhn_check and not _luhn_valid(token):
                return token
            counts[_rule.kind] = counts.get(_rule.kind, 0) + 1
            return _rule.placeholder if redact else token

        if redact:
            out = rule.pattern.sub(_repl, out)
        else:
            for match in rule.pattern.finditer(out):
                if rule.luhn_check and not _luhn_valid(match.group(0)):
                    continue
                counts[rule.kind] = counts.get(rule.kind, 0) + 1
    return out, counts


def _walk_json(node: Any, *, redact: bool, counts: dict[str, int]) -> Any:
    if isinstance(node, str):
        scrubbed, found = scan_and_scrub_text(node, redact=redact)
        for k, v in found.items():
            counts[k] = counts.get(k, 0) + v
        return scrubbed
    if isinstance(node, list):
        return [_walk_json(item, redact=redact, counts=counts) for item in node]
    if isinstance(node, dict):
        return {k: _walk_json(v, redact=redact, counts=counts) for k, v in node.items()}
    return node


@dataclass
class PrivacyScanResult:
    """Summary of secrets/PII found and whether outbound payload was scrubbed."""

    findings_counts: dict[str, int]
    redacted: bool
    scrubbed_body: dict[str, Any] | None

    @property
    def has_leaks(self) -> bool:
        return bool(self.findings_counts)

    @property
    def max_severity(self) -> str:
        sev_map = {r.kind: r.severity for r in PRIVACY_RULES}
        order = {"none": 0, "warning": 1, "high": 2, "critical": 3}
        best = "none"
        for kind in self.findings_counts:
            sev = sev_map.get(kind, "warning")
            if order[sev] > order[best]:
                best = sev
        return best

    def summary_labels(self) -> list[str]:
        return sorted(self.findings_counts.keys())


def inspect_payload_privacy(
    body_json: dict[str, Any] | None, *, mode: str
) -> PrivacyScanResult:
    """Inspect prompt payload fields for secrets/PII; redact when mode == 'redact'."""
    if mode == "off" or not isinstance(body_json, dict):
        return PrivacyScanResult(findings_counts={}, redacted=False, scrubbed_body=body_json)

    redact = mode == "redact"
    counts: dict[str, int] = {}
    working = copy.deepcopy(body_json) if redact else body_json

    for field_name in _PROMPT_FIELDS:
        if field_name in working:
            result = _walk_json(working[field_name], redact=redact, counts=counts)
            if redact:
                working[field_name] = result

    return PrivacyScanResult(
        findings_counts=counts,
        redacted=bool(redact and counts),
        scrubbed_body=working if (redact and counts) else body_json,
    )
