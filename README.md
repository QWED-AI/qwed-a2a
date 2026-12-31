<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/qwed-lockup-white.svg">
    <img src="assets/qwed-lockup.svg" alt="QWED" height="56">
  </picture>
  <h1>QWED A2A</h1>
  <h3>Zero-Trust Verification Interceptor for Agent-to-Agent Communication</h3>

  > **QWED A2A** intercepts every payload between autonomous agents, runs deterministic verification, and either **forwards** or **blocks** the message — with a signed JWT attestation proving the decision.

  <p>
    <b>Agents don't trust each other. QWED verifies for them.</b>
  </p>

  [![PyPI](https://img.shields.io/pypi/v/qwed-a2a.svg)](https://pypi.org/project/qwed-a2a/)
  [![License](https://img.shields.io/badge/License-Apache%202.0-green.svg)](LICENSE)
  [![Python](https://img.shields.io/badge/Python-3.11+-blue.svg)](https://www.python.org/)
  [![Tests](https://github.com/QWED-AI/qwed-a2a/actions/workflows/ci.yml/badge.svg)](https://github.com/QWED-AI/qwed-a2a/actions)
  [![CodSpeed](https://img.shields.io/endpoint?url=https://codspeed.io/badge.json)](https://app.codspeed.io/QWED-AI/qwed-a2a?utm_source=badge)
  [![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=QWED-AI_qwed-a2a&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=QWED-AI_qwed-a2a)
  [![QWED Security](https://img.shields.io/badge/GitHub_Marketplace-QWED_Security_%E2%9C%93-2ea44f?style=flat&logo=github&logoColor=white)](https://github.com/marketplace/qwed-security)
  [![Snyk](https://img.shields.io/badge/Snyk-Security_Monitored-4C4F4D?logo=snyk&logoColor=white)](https://snyk.io/test/github/QWED-AI/qwed-a2a)
  [![GitHub stars](https://img.shields.io/github/stars/QWED-AI/qwed-a2a?style=social)](https://github.com/QWED-AI/qwed-a2a)

  <a href="https://www.nvidia.com/en-us/startups/"><img src="https://img.shields.io/badge/NVIDIA-Inception_Program-76B900?style=for-the-badge&logo=nvidia&logoColor=white" alt="NVIDIA Inception Program" height="28"></a>

  <br>

  <a href="#-quick-start">Quick Start</a> ·
  <a href="#-how-it-works">How It Works</a> ·
  <a href="#-verification-engines">Engines</a> ·
  <a href="#-zero-trust-boundary">Trust Boundary</a> ·
  <a href="#-crypto-attestations">Attestations</a> ·
  <a href="https://docs.qwedai.tech/a2a/overview">📖 Full Documentation</a>
</div>

---

## 🎯 What is QWED A2A?

QWED A2A is a **verification interceptor** for Google's [Agent-to-Agent (A2A) protocol](https://google.github.io/A2A/). It sits between autonomous agents and verifies every inter-agent payload before it reaches the recipient.

**This is NOT a domain guard.** Unlike QWED Finance (banking math) or QWED Legal (citations), A2A is **infrastructure-level** — it intercepts ALL agent communication and routes to the right verification engine.

| Without A2A | With A2A |
|-------------|----------|
| Agent sends wrong total → **Propagates** downstream | **Blocked** — math hallucination detected |
| Agent sends `os.system()` code → **Executes** on receiver | **Blocked** — known dangerous constructs detected (heuristic: a clean scan is `heuristic_pass`, never `verified`) |
| Agent makes contradictory claims → **Accepted** silently | **Blocked** — logical contradiction caught |
| Rogue agent floods messages → **No limit** — DoS possible | **Rate-limited** — token bucket enforced |
| No audit trail → Nothing to prove | **JWT attestation** — cryptographic proof of every decision |

---

## ⚡ Quick Start

### Prerequisites — Signing Key

QWED A2A requires a persistent ECDSA P-256 signing key for audit continuity
(ephemeral per-process keys broke cross-restart verification). Set the key via the
`QWED_A2A_SIGNING_KEY_PEM` environment variable:

```bash
# Generate a new P-256 private key (PKCS#8 format):
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt > qwed-a2a-key.pem

# Set the environment variable:
export QWED_A2A_SIGNING_KEY_PEM=$(cat qwed-a2a-key.pem)
```

### Installation

```bash
# From PyPI
pip install "qwed-a2a>=0.3.0"
```

```bash
# From source (for development)
git clone https://github.com/QWED-AI/qwed-a2a.git
cd qwed-a2a
pip install -e ".[dev]"
```

### Your First Verification

```python
import asyncio
from qwed_a2a.interceptor import A2AVerificationInterceptor
from qwed_a2a.protocol.schema import AgentMessage, PayloadType

interceptor = A2AVerificationInterceptor()

# Trust the communicating agents (Zero-Trust default)
interceptor.trust.trust_agent("procurement-agent")
interceptor.trust.trust_agent("treasury-agent")

message = AgentMessage(
    sender_agent_id="procurement-agent",
    receiver_agent_id="treasury-agent",
    payload_type=PayloadType.FINANCIAL_TRANSACTION,
    payload={
        "data": {
            "claimed_total": 150.00,
            "line_items": [
                {"description": "Widget A", "amount": 50.00, "quantity": 2},
                {"description": "Widget B", "amount": 25.00, "quantity": 2},
            ]
        }
    }
)

async def main():
    verdict = await interceptor.intercept(message, trace_id="demo_001")
    print(f"Status:  {verdict.status.value}")    # verified ✅
    print(f"Engine:  {verdict.engine_used}")      # finance_guard
    print(f"JWT:     {verdict.attestation_jwt[:50]}...")

asyncio.run(main())
```

**Output:**
```text
Status:  verified
Engine:  finance_guard
JWT:     eyJhbG...<truncated example token — not a real credential>
```

---

## 🔬 How It Works

Every inter-agent message flows through **four deterministic stages**:

```text
┌──────────────────────────────────────────────────────────────────┐
│                    QWED A2A INTERCEPTOR                          │
│                                                                  │
│  Agent A ──▶ [Schema] ──▶ [Trust] ──▶ [Engine] ──▶ [JWT] ──▶ ? │
│               Validate     Boundary    Verify      Sign          │
│                                                                  │
│                                         │                        │
│                              ┌──────────┴──────────┐            │
│                              ▼                      ▼            │
│                        ✅ VERIFIED              ❌ BLOCKED       │
│                        + attestation            + reason         │
│                        → Agent B                → Agent A        │
└──────────────────────────────────────────────────────────────────┘
```

> Only the finance guard's deterministic pass is `VERIFIED`. Every other outcome — `heuristic_pass` (code guard, and a logic check that found no contradiction), `unverifiable` and `error` — is not admissible; see [Verdicts & Admissibility](#-verdicts--admissibility).

| Stage | Component | What It Does |
|-------|-----------|-------------|
| **0. Schema** *(endpoint layer)* | Pydantic `AgentMessage` | Validates sender/receiver IDs, payload type, timestamp — runs at FastAPI before `intercept()` |
| **1. Trust** | `TrustBoundary` | Blocklists, allowlists, pair blocks, token-bucket rate limiting |
| **2. Engine** | `_route_to_engine()` | Routes to `finance_guard`, `logic_guard`, `code_guard`, or returns `unverifiable` |
| **3. Verdict + JWT** | `A2ACryptoService` | Builds verdict and signs with ES256 JWT (payload hash, trace ID). UNVERIFIABLE verdicts carry no JWT |

---

## 🛡️ Verification Engines

### 🧮 Finance Guard — Decimal Arithmetic

Recomputes totals from line items using `decimal.Decimal`. Catches math hallucinations.

```python
# Agent claims total is $999.99, but line items add up to $150.00
# → ❌ BLOCKED: "Mathematical hallucination detected: claimed_total=999.99, computed_total=150.00"
```

> **Precision:** `ROUND_HALF_UP` quantized to `0.01`. Floating-point arithmetic is **never** used.
>
> **Sign domain:** negative `claimed_total`, `amount` or `quantity` returns **UNVERIFIABLE**. The payload has no credit/debit convention, so a sign-inverted transaction cannot be verified even when its arithmetic holds.

### ⚖️ Logic Guard — Contradiction Detection

Detects logical contradictions using set-based analysis. If a claim is both asserted and negated, the message is blocked. Finding no contradiction returns **HEURISTIC_PASS**, not `VERIFIED`: string matching cannot see semantic contradictions (`"paid"` vs `"unpaid"`) or homoglyphs, so absence of a detected contradiction is not proof of consistency.

```python
# Agent says "budget_approved" AND "budget_approved is false"
# → ❌ BLOCKED: "Logical contradiction detected: claims both asserted and negated: ['budget_approved']"
```

> **Determinism:** Contradictions are `sorted()` before output — stable across all environments.
>
> **Normalization:** claims are compared after Unicode NFKC, removal of invisible format characters (e.g. zero-width space), `casefold()` and whitespace collapsing, so `"UserIsAdmin"` vs `"userisadmin"` or `"payment sent"` vs `"payment  sent"` is caught. `negated` must be a boolean; anything else is **UNVERIFIABLE**. Cross-script homoglyphs are not detected — this is string matching, not semantic logic.

### 🔒 Code Guard — AST + Heuristic Security Scan

Scans code payloads using a **dual-layer approach**:

**Layer 1 — AST structural analysis (primary):** Parses code into an abstract syntax tree and detects direct dangerous constructs structurally:

| Threat | Example |
|--------|---------|
| Dangerous calls | `eval(`, `exec(`, `compile(`, `__import__(` (also via `builtins.` / `__builtins__.`) |
| Dangerous receiver methods | `subprocess.run(`; `os.system(`, `os.popen(`, `os.exec*(`, `os.spawn*(`, `os.posix_spawn(`, `os.startfile(` — same for `posix` / `nt` |
| Dangerous imports | `import subprocess`, `import importlib`, `import ctypes`; `from os import *`, `from os import system` |
| `getattr` on a dangerous module | `getattr(os, "system")`, or any runtime-chosen name: `getattr(os, name)` |

Receivers are resolved through every binding a name may have (#119): `import os as o; o.system(...)`, `x = os; x.system(...)` (alias chains of any length and order, and a later re-assignment does not hide an earlier binding), `s = os.system; s(...)`, `from posix import system as s; s(...)`, `e = eval; e(...)`, `g = getattr; g(os, "system")`, and annotated (`x: T = os`), walrus (`(x := os)`) and tuple-unpacking (`a, b = os, 1`) bindings are all blocked. A local re-binding of `eval` cannot hide a builtin `eval(...)` call.

**Layer 2 — Regex heuristic scan (secondary):** Catches obfuscation patterns that survive AST parsing:

| Pattern | Catches |
|---------|---------|
| `getattr_builtin` | `getattr(__builtins__, ...)` |
| `builtins_dict_access` | `__builtins__.__dict__[`, `builtins.__dict__[` |
| `base64_exec` | `b64decode(` encoded payloads |
| `dynamic_import` | `__import__(` dynamic imports |
| `os_system` | `os.system(` shell execution |
| `os_popen` | `os.popen(` process spawning |

> **Result:** Returns `BLOCKED` if any threat is found (noting which layer detected it), or `HEURISTIC_PASS` if both layers are clean. A `HEURISTIC_PASS` is *not* a deterministic guarantee — it means no known dangerous constructs were found, and it is not admissible.
>
> **Known gaps:** a blocklist over arbitrary code cannot be made sound. Not detected today: subscript callees (`[eval][0](...)`, `d["e"](...)`), modules reached through objects (`sys.modules["os"]`), bindings made by `for`/`with`/function arguments or attributes of other objects, and unlisted modules with side effects (`shutil`, `pickle`, `runpy`, `code`, `socket`, ...). Never execute a `heuristic_pass` payload without your own sandbox or allowlist.

### 📦 Passthrough (Unverifiable)

Messages with `payload_type` of `GENERAL` or `DATA_QUERY` have no verification engine. The interceptor returns an **UNVERIFIABLE** verdict — the message is not forwarded, and no JWT attestation is issued. This prevents false cryptographic claims about unverified content.

### ⚠️ Engine Errors

If a verification engine raises an unexpected exception, the interceptor always fails closed with an **ERROR** verdict — never `VERIFIED`. `ERROR` is distinct from `BLOCKED` (content checked and rejected): it means verification did not complete (the engine may have failed after partially processing the payload), so treat it as block-equivalent and retry or alert. The `reason` names only the exception type. Errors are counted under `total_errors` in `/a2a/metrics`.

### ✅ Verdicts & Admissibility

Only `VERIFIED` is admissible. Gate on `verdict.admissible` (also present in the `/a2a/intercept` JSON response) — never on `status != "blocked"`, which would admit heuristic, unverifiable and errored messages.

| Status | Meaning | Signed JWT | Admissible |
|--------|---------|:----------:|:----------:|
| `verified` | A deterministic engine (finance guard) recomputed the claims and they checked out | ✅ | ✅ |
| `heuristic_pass` | A heuristic check found no problem (code guard scan, logic guard contradiction match) — not a proof | ✅ | ❌ |
| `blocked` | Verification failed, or the trust boundary refused the message | ✅ | ❌ |
| `error` | The engine crashed before verification completed; no outcome was established (fail closed) | ✅ | ❌ |
| `unverifiable` | No engine could assess the payload | ❌ | ❌ |

```python
verdict = await interceptor.intercept(message, trace_id=trace_id)
if verdict.admissible:
    process(message)
else:
    reject_or_escalate(verdict.status, verdict.reason)
```

> **Renamed after 0.3.0:** `forwarded` is now `verified` (#13). `VerdictStatus.FORWARDED` remains a deprecated alias of `VerdictStatus.VERIFIED`, and the legacy wire value `"forwarded"` is still accepted on input (HTTP verdicts, attestation claims), so 0.3.x tokens keep verifying on upgraded readers. 0.3.x readers accept the new `"verified"` claim at the signature/claims layer, but any 0.3.x consumer that compares the claim to `"forwarded"` will deny new tokens (fail closed) until it is updated. See the CHANGELOG for migration steps.

---

## 🔐 Zero-Trust Boundary

The `TrustBoundary` enforces **deny-all by default**. No communication is allowed unless explicitly permitted.

```python
from qwed_a2a.security.trust_boundary import TrustBoundary

# Deny all by default
boundary = TrustBoundary()  # default_allow=False

# Explicitly trust specific agents
boundary.trust_agent("procurement-agent")
boundary.trust_agent("treasury-agent")

# Block a rogue agent globally
boundary.block_agent("rogue-agent-007")

# Block a specific pair
boundary.block_pair("agent-A", "agent-B")
```

### Evaluation Order

| Step | Check | On Failure |
|------|-------|------------|
| 1 | Sender on global blocklist? | **BLOCKED** |
| 2 | Receiver on global blocklist? | **BLOCKED** |
| 3 | Pair explicitly blocked? | **BLOCKED** |
| 4 | (Strict mode) Neither in allowlist? | **BLOCKED** |
| 5 | Sender's total bucket has tokens? | **RATE LIMITED** |
| 6 | Pair bucket has tokens? | **RATE LIMITED** |
| ✅ | All passed | **ALLOWED** |

Through the interceptor and `/a2a/intercept`, every refusal returns the same `blocked` verdict (engine `trust_boundary`, reason `Trust boundary violation: communication not permitted`), so the reason does not say which check failed. The specific cause is logged server-side with the trace ID. Whether a message is allowed or blocked is still visible to the caller. Direct `TrustBoundary.evaluate()` callers still get the detailed reason.

### Token-Bucket Rate Limiting

- **Algorithm:** Token bucket (not fixed-window) — smooth, fair enforcement
- **Two limits:** each (sender, receiver) pair gets `max_requests_per_minute` (default 60), and each sender gets `max_sender_requests_per_minute` across all its receivers (defaults to `max_requests_per_minute`). A request needs a token from both, so switching `receiver_agent_id` does not reset the sender's limit.
- **Keyed on the authenticated sender:** over HTTP the limits apply to the API key's agent, so a caller cannot spend another agent's budget by naming it in `sender_agent_id`, and requests without a valid key are refused (401) before any bucket is touched.
- **Refused requests cost nothing:** a refused request consumes no tokens and allocates no state.
- **Eviction:** Buckets idle for 5 min are evicted to prevent memory exhaustion. Refused requests do not count as activity.
- **Map spray prevention:** Rate-limit state is only allocated **after** allowlist checks pass
- **Counts requests, not CPU time:** a limit of 60/min bounds how many messages are verified, not how long each takes. The time per message is bounded by `engine_timeout_seconds` (see [Engine execution budget](#engine-execution-budget)).

```python
from qwed_a2a.protocol.endpoints import configure_interceptor
from qwed_a2a.protocol.schema import InterceptorConfig
from qwed_a2a.security.trust_boundary import TrustBoundary

# 60/min per pair, at most 300/min per sender across all receivers
boundary = TrustBoundary(max_requests_per_minute=60, max_sender_requests_per_minute=300)

# Same limits for the HTTP gateway's interceptor
configure_interceptor(InterceptorConfig(max_sender_requests_per_minute=300))
```

---

## 🔏 Crypto Attestations

VERIFIED, BLOCKED, HEURISTIC_PASS, and ERROR verdicts include a signed **ES256 JWT attestation** whose `verdict` claim states the outcome — a valid attestation is not an admission decision, so after `verify_attestation()` succeeds, gate on `A2ACryptoService.is_admissible(claims)` (fails closed on anything but an admissible verdict). UNVERIFIABLE verdicts carry **no JWT** — issuing a signed token for unverified content would be a false cryptographic claim.

```json
{
  "iss": "did:qwed:a2a:local",
  "sub": "sha256:e3b0c44298fc1c...",
  "iat": 1711411200,
  "exp": 1711411500,
  "jti": "a2a_trace_001",
  "qwed_a2a": {
    "version": "1.0",
    "verdict": "verified",
    "engine": "finance_guard",
    "sender": "procurement-agent",
    "receiver": "treasury-agent"
  }
}
```

| Feature | Details |
|---------|---------|
| **Algorithm** | ECDSA P-256 (ES256) |
| **Tamper detection** | `sub` claim contains SHA-256 hash of original payload |
| **Identity** | DID-based issuer (`did:qwed:a2a:local`) |
| **Expiry** | 300 seconds (5 minutes) default — short-lived attestation token validity window |
| **Key persistence** | Ephemeral keys replaced by `QWED_A2A_SIGNING_KEY_PEM` env var for audit continuity |
| **Replay scope** | Consumption state is process-local by default — share one registry object across in-process instances, or inject an out-of-process store implementing the replay contract, for multi-worker protection; injected retention must cover token lifetime |
| **Trace uniqueness** | Reusing a `trace_id` within its validity window raises `ValueError` at signing — each attestation needs a unique `jti` |

### Fail-Closed Attestations

`cryptography` and `PyJWT` are required dependencies. If they are unavailable,
the interceptor raises at startup instead of returning unsigned verdicts. Signing
failures also fail closed so `attestation_jwt=None` is never emitted as a normal
verdict.

The signing key is also fail-closed: if `QWED_A2A_SIGNING_KEY_PEM` is not set,
the first call to sign an attestation raises `RuntimeError` rather than silently
falling back to an ephemeral key.

### Cross-deployment verification (trusted issuers)

By default an attestation verifies only against the issuing deployment's own
key — a token from another deployment fails closed as an unknown issuer, so
sharing one private key across deployments (which would let any agent mint
attestations as any other) is never required and never works.

To verify peer attestations, register each trusted issuer with its deployment
ID and JWKS — copy the entry verbatim from the peer's
`/.well-known/jwks.json`:

```bash
QWED_A2A_TRUSTED_ISSUERS='{"did:qwed:a2a:peer": {"deployment_id": "peer-deploy", "jwks": {"keys": [{"kty": "EC", "crv": "P-256", "kid": "peer-key-id", "x": "<base64url-x>", "y": "<base64url-y>"}]}}}'
```

Replace the `kid`/`x`/`y` placeholders with the peer's real values (the
object above is schematic — paste actual coordinates, not the angle
brackets). `verify_attestation(token, context)` then tries the peer's
keys until one verifies the signature (unknown issuers, kid mismatches,
and deployment mismatches fail closed), or pass an explicit
`trusted_issuers` mapping instead of the env var. Key rotation takes
effect without a restart.

---

## 🚀 FastAPI Gateway

QWED A2A includes a ready-to-use HTTP gateway. Because the interceptor uses a zero-trust default posture, you must whitelist agents via the `QWED_A2A_TRUSTED_AGENTS` environment variable — and every `/a2a/intercept` caller must authenticate with a per-agent API key. The key's agent identity overrides the body's `sender_agent_id`; there is no anonymous access.

```python
from fastapi import FastAPI
from qwed_a2a.protocol.endpoints import router, wellknown_router

app = FastAPI(title="QWED A2A Gateway")
app.include_router(router)
app.include_router(wellknown_router)

# QWED_A2A_TRUSTED_AGENTS="agent-A,agent-B" QWED_A2A_API_KEYS='{"key-for-A": "agent-A", "key-for-B": "agent-B"}' uvicorn main:app --host 0.0.0.0 --port 8000
```

`QWED_A2A_API_KEYS` is a JSON object mapping each API key to its agent ID. Keys are read per request, so rotation needs no restart; missing, unknown, or unconfigured keys fail closed with 401. Agent IDs are normalized to the `AgentMessage` contract (trimmed, max 256 chars, no control characters) — entries that violate it are dropped and their keys denied.

```python
from fastapi import FastAPI
from qwed_a2a.protocol.endpoints import router, wellknown_router

app = FastAPI(title="QWED A2A Gateway")
app.include_router(router)
app.include_router(wellknown_router)

# QWED_A2A_TRUSTED_AGENTS="agent-A,agent-B" uvicorn main:app --host 0.0.0.0 --port 8000
```

### Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/a2a/intercept` | POST | Verify agent message — returns verdict + attestation |
| `/a2a/health` | GET | Service health check |
| `/a2a/metrics` | GET | Intercept metrics (verified, blocked, errors; `total_forwarded` kept as a deprecated alias of `total_verified`) |
| `/.well-known/jwks.json` | GET | Public JWK set for JWT verification |

### Request size limits

Size limits are enforced by the router itself, so they apply wherever `router` is mounted, with no middleware to wire:

- **HTTP body:** `POST /a2a/intercept` rejects bodies larger than `max_payload_size_bytes` + 64 KiB (envelope allowance) with **413**, *before* the body is buffered or parsed. A declared `Content-Length` is checked up front, and chunked bodies are capped as they stream in. An invalid `Content-Length` returns 400.
- **Payload:** `intercept()` blocks any payload whose compact UTF-8 JSON exceeds `max_payload_size_bytes` (`blocked`, engine `size_limit`) before trust evaluation or any engine runs. This also covers direct library callers.
- **Code:** the code guard blocks code over **256 KiB** before `ast.parse`, which amplifies memory by ~140-250x.

Keep a reverse-proxy body limit as well (for example nginx `client_max_body_size`) as outer defense in depth.

### Engine execution budget

Verification engines run on a small dedicated thread pool, off the event loop, so `/a2a/health`, `/a2a/metrics`, JWKS and other intercepts keep answering while an engine works. Each run has a wall-clock budget, `engine_timeout_seconds` (default 5 s; must be greater than 0 and at most 60 s); a run that exceeds it fails closed with **ERROR** (engine `engine_timeout`). At most 36 runs per interceptor are in flight (4 running, 32 waiting for a thread); beyond that a run is refused at once with **ERROR** (engine `engine_busy`) rather than queued without bound, and a waiting run whose caller already timed out is skipped. Call `interceptor.close()` from your application's shutdown hook to release the pool.

Limits to know: Python cannot kill a running thread, so a timed-out run that already started finishes in the background and holds its thread until it does — under sustained overload, runs time out or are refused (fail closed). Long C-level calls that hold the GIL (`ast.parse`, regex) can still delay the loop; the size limits above are what bound those. Each worker process has its own pool and state — multiple workers add capacity, not isolation.

### cURL Test

```bash
curl -X POST http://localhost:8000/a2a/intercept \
  -H "Content-Type: application/json" \
  -H "X-API-Key: key-for-A" \
  -d '{
    "sender_agent_id": "agent-A",
    "receiver_agent_id": "agent-B",
    "payload_type": "general",
    "payload": {"message": "Hello!"}
  }'
```

The `X-API-Key` header selects the caller: the response is processed
and attested as that key's agent even if `sender_agent_id` names
someone else. Direct library callers (no HTTP) own identity binding
themselves: pass the identity you authenticated as
`intercept(message, trace_id=..., authenticated_sender=agent_id)`, and
trust, rate limits, metrics and the attestation bind to it. Without it,
`sender_agent_id` is an unauthenticated claim, so a caller naming
another agent spends that agent's rate limit. The interceptor logs a
warning (at most once a minute) when `authenticated_sender` is missing.
Never feed untrusted IDs to `intercept()`.

---

## 🏗️ Architecture

```text
qwed-a2a/
├── src/qwed_a2a/
│   ├── interceptor.py          # Core verification pipeline
│   ├── protocol/
│   │   ├── schema.py           # Pydantic models (AgentMessage, Verdict, Config)
│   │   └── endpoints.py        # FastAPI router with /a2a/intercept
│   ├── security/
│   │   ├── trust_boundary.py   # Zero-trust enforcement + token-bucket rate limiter
│   │   └── crypto.py           # ES256 JWT attestations (A2ACryptoService)
│   └── utils/
│       └── telemetry.py        # Sentry integration + structured logging
├── tests/
│   ├── test_interceptor.py     # Financial, logic, code, general test suites
│   └── conftest.py             # Shared fixtures
├── pyproject.toml
└── LICENSE                     # Apache 2.0
```

---

## ⚙️ Configuration

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enable_financial_verification` | `bool` | `True` | Route financial payloads to math verification |
| `enable_logic_verification` | `bool` | `True` | Route logic assertions to contradiction checks |
| `enable_code_verification` | `bool` | `True` | Route code payloads to regex security scanning |
| `block_on_error` | `bool` | `True` | **Deprecated, no effect.** Engine errors always fail closed with `ERROR`; setting `False` emits a `DeprecationWarning` and logs a warning |
| `max_payload_size_bytes` | `int` | `1,048,576` | Maximum payload size (1 MiB; allowed range 1 KiB-10 MiB). Enforced on the HTTP body (413) and in `intercept()` (`blocked`); see [Request size limits](#request-size-limits) |
| `engine_timeout_seconds` | `float` | `5.0` | Wall-clock budget per engine run (greater than 0, at most 60 s); exceeding it fails closed with `ERROR` (engine `engine_timeout`). See [Engine execution budget](#engine-execution-budget) |
| `max_requests_per_minute` | `int` | `60` | Rate limit per (sender, receiver) pair (1 to 1,000,000). Used when the interceptor builds its own `TrustBoundary`, as the HTTP gateway does |
| `max_sender_requests_per_minute` | `int \| None` | `None` | Rate limit on a sender's total across all receivers (1 to 1,000,000); `None` means `max_requests_per_minute`. Same scope as above |
| `trusted_agents` | `List[str]` | `None` | Agent IDs pre-added to the trust boundary allowlist |

---

## 🧪 Testing

```bash
# Run all tests
pytest tests/ -v

# Run specific test suite
pytest tests/test_interceptor.py::TestInterceptorFinancial -v
pytest tests/test_interceptor.py::TestInterceptorCode -v
pytest tests/test_interceptor.py::TestInterceptorLogic -v
```

All tests use deterministic `trace_id` injection — no randomness, fully reproducible.

---

## 📋 Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| `pydantic` | ≥2.5.0, <3.0.0 | Schema validation (AgentMessage, Config) |
| `fastapi` | ≥0.104.0, <1.0.0 | HTTP gateway for inter-agent routing |
| `cryptography` | ≥41.0.0, <51.0.0 | ECDSA P-256 key generation for attestations |
| `PyJWT` | ≥2.15.0, <3.0.0 | JWT signing and verification |
| `sentry-sdk` | ≥2.13.0, <3.0.0 | Error tracking and telemetry |
| `urllib3` | ≥2.8.0, <3.0.0 | HTTP transport floor — urllib3<2.8.0 has known CVEs (transitive via sentry-sdk) |

---

## 🌐 Part of the QWED Ecosystem

QWED A2A is the infrastructure-level verification gateway in the QWED ecosystem:

| Package | What It Does | Link |
|---------|-------------|------|
| **qwed** | Core verification engines (Math, Logic, SQL, Code) | [GitHub](https://github.com/QWED-AI/qwed-verification) |
| **qwed-a2a** | **This repo** — Agent-to-Agent verification interceptor | — |
| **qwed-finance** | Banking, loans, NPV, ISO 20022 verification | [GitHub](https://github.com/QWED-AI/qwed-finance) |
| **qwed-legal** | Contracts, deadlines, citations, jurisdiction | [GitHub](https://github.com/QWED-AI/qwed-legal) |
| **qwed-tax** | Tax compliance & withholding verification | [GitHub](https://github.com/QWED-AI/qwed-tax) |
| **qwed-infra** | IaC verification (Terraform, IAM, Cost) | [GitHub](https://github.com/QWED-AI/qwed-infra) |
| **qwed-mcp** | Claude Desktop MCP integration | [GitHub](https://github.com/QWED-AI/qwed-mcp) |

📖 [Full Documentation](https://docs.qwedai.tech/a2a/overview) · 🎓 [Free Course](https://github.com/QWED-AI/qwed-learning)

---

## 📄 License

Apache 2.0 — See [LICENSE](LICENSE) for details.

Redistributions keep the attribution in [NOTICE](https://github.com/QWED-AI/qwed-a2a/blob/main/NOTICE), and [TRADEMARKS.md](https://github.com/QWED-AI/qwed-a2a/blob/main/TRADEMARKS.md) says how the QWED name and logo may be used.

---

<div align="center">
  <sub>Built with ❤️ by <a href="https://github.com/QWED-AI">QWED-AI</a></sub>
</div>
