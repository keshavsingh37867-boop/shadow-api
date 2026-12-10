# Shadow API

**A lightweight HTTP monitoring proxy that catches rogue loops, retry storms, and unoptimized prompts before they spike your startup's cloud or LLM bill.**

---

## Problem Statement

Early-stage startups integrate OpenAI, Anthropic, Gemini, Stripe, Google Maps, and Twilio directly via client SDKs. A single frontend `useEffect` bug, recursive agent loop, unthrottled 429 retry storm, or bloated uncached system prompt can silently burn hundreds of dollars overnight before a billing alert arrives.

**Shadow API** drops in front of third-party API calls with a **1-line `base_url` change**, inspects traffic in real time with **zero external runtime dependencies** (Python 3.10+ standard library), alerts developers immediately, and optionally circuit-breaks runaway traffic with `HTTP 429`.

---

## Key Capabilities

1. **Drop-In Reverse Proxy + Streaming SSE Support**
   - Provider routes: `/proxy/openai/...`, `/proxy/anthropic/...`, `/proxy/gemini/...`, `/proxy/stripe/...`, `/proxy/maps/...`, `/proxy/twilio/...`, `/proxy/serper/...`, plus root aliases (`/v1/chat/completions`, `/v1/messages`, `/v1beta/...`).
   - Full `text/event-stream` SSE chunk forwarding with live usage extraction and fallback token estimation.
   - Redacts sensitive headers (`Authorization`, `x-api-key`, `x-goog-api-key`, `Cookie`) before persistence.
2. **Rogue Loop & Retry-Storm Detection**
   - Canonical request fingerprinting (ignores volatile keys like `request_id`, `timestamp`, `nonce`, whitespace) over sliding time windows.
   - Detects tight identical loops (`rogue_loop`), caller-endpoint bursts (`velocity_spike`), and rapid `429`/`5xx` failure hammering (`retry_storm`).
3. **Unoptimized Prompt Analyzer & Cost Estimator**
   - Breaks prompts into `system`, `history`, `user`, and `tools` token budgets.
   - Flags `system_prompt_bloat` (missing prompt caching), `unbounded_context_history` (quadratic $O(N^2)$ turn growth), `model_overprovisioning` (flagship models on trivial short prompts), `tool_schema_bloat`, and `unbounded_max_tokens`, complete with estimated monthly savings and code fix snippets.
4. **Active Cost-Saving Engine (Auto-Pilot)**
   - **Smart & Semantic Response Cache:** Serves both exact repeats (`X-Shadow-Cache: HIT`) and paraphrased near-duplicate LLM prompts via cosine similarity with numeric entity safety (`X-Shadow-Cache: SEMANTIC-HIT`) in ~1ms at `$0.00` upstream cost.
   - **Auto-Downgrade Trivial Prompts:** Automatically routes small classification/extraction calls from flagship models (`gpt-4o`, `claude-3-7-sonnet`, `gemini-2.5-pro`, `o1`, etc.) down to mini/flash equivalents (`gpt-4o-mini`, `claude-3-5-haiku`, `gemini-2.5-flash`) with live `Before -> After` savings tracking.
   - **Token & History Guardrails:** Injects safe `max_tokens` limits on unbounded flagship calls and optionally trims runaway conversation history.
   - **Read-Only Audit Guarantee:** Switching to `audit` mode bypasses all request mutations and cache overrides.
5. **Smart Intelligence & Privacy Guard (v3)**
   - **Adaptive Baseline Z-Score Spike Detection (`baseline_spike`):** Learns each service's rolling call-rate baseline and catches sudden multi-sigma bursts even below static RPM thresholds.
   - **Per-Service Daily Quotas:** Set individual daily USD budgets per microservice (`POST /api/services/budget` or in the Top Callers panel) to isolate runaway agents without halting healthy services.
   - **Outbound Secret & PII Leak Guard (`pii_secret_leak`):** Scans LLM prompts for AWS access keys, API secret tokens, private keys, JWTs, Luhn-validated payment cards, SSNs, and emails, alerting developers and auto-scrubbing sensitive payloads before they leave your network (`X-Shadow-Privacy: redacted`).
6. **Live Developer Dashboard, Kill Switch & Prompt Sandbox**
   - **Dollars Saved vs. Spent** KPI strip, dual-bar timeline chart, and CSV telemetry export (`/api/export/calls.csv`).
   - **Emergency Kill Switch** (`emergency_kill_switch`) and **Enforce (`HTTP 429`)** circuit breaker.
   - **Interactive Prompt Optimizer Sandbox** to test any prompt before deploying and preview exact monthly savings.
   - Built-in **Mock Upstream Server** (`127.0.0.1:8788`) and **10 Incident, Privacy & Savings Simulators** requiring zero external API keys.

---

## Quickstart (Zero Dependencies)

```bash
cd "/Users/keshav/Downloads/Shadow API"
python3 -m shadow_proxy --mode enforce
```

Open the live dashboard at:
- **Dashboard:** `http://127.0.0.1:8787/dashboard`
- **Proxy Base:** `http://127.0.0.1:8787/proxy/<provider>/...`

Use the **Interactive Demo Traffic & Incident Simulator** inside the dashboard (or run `python3 examples/demo_app.py`) to test:
- Healthy Startup Traffic
- Rogue While-Loop Bug
- Unoptimized Mega-Prompt + History
- Flagship Model Over-Provisioning
- 429/500 Retry Storm
- Uncached Cloud API Burst

### CLI Options

```bash
python3 -m shadow_proxy \
  --port 8787 \
  --mode enforce \
  --webhook-url https://hooks.slack.com/services/YOUR/WEBHOOK/URL
```

Pass `--default-mock` if you want all `/proxy/<provider>/...` traffic routed to the local mock upstream without setting `X-Shadow-Mode: mock`.

---

## 1-Line SDK Integration

```python
from openai import OpenAI

client = OpenAI(
    api_key="YOUR_KEY",
    base_url="http://127.0.0.1:8787/proxy/openai/v1",
    default_headers={"X-Shadow-Service": "billing-agent", "X-Shadow-Env": "prod"},
)
```

---

## Running Automated Tests

```bash
python3 -m unittest discover -s tests -v
```
