# Changelog

## [Unreleased]

### Security

- [#135](https://github.com/QWED-AI/qwed-a2a/issues/135) `.qwed.yml` no
  longer suppresses QWED Security's `hardcoded-secret` rule for the whole of
  `src/qwed_a2a/security/crypto.py`. A credential committed there is now
  reported like anywhere else. The entry also lacked the keys QWED Security
  now requires (`expires`, `approved_by`, `ticket`), which failed every push
  scan on `main`.
- [#131](https://github.com/QWED-AI/qwed-a2a/issues/131),
  [#134](https://github.com/QWED-AI/qwed-a2a/issues/134) In `ci.yml`,
  `codspeed.yml` and `sonar.yml`, the jobs that build or run a pull request's
  code no longer hold secrets or `id-token`. `snyk.yml` still does
  ([#201](https://github.com/QWED-AI/qwed-a2a/issues/201)).
  - `ci.yml`: Mergify is removed (the CI Insights upload, `MERGIFY_TOKEN`
    and the unused `.mergify.yml` auto-merge rule). Codecov uploads
    tokenless.
  - `codspeed.yml`: pull requests upload tokenless from a job without
    `id-token`; pushes to `main` and manual runs keep OIDC.
  - `sonar.yml`: tests and coverage run in a job without secrets; the scan
    job with `SONAR_TOKEN` gets the coverage report as an artifact.
- [#120](https://github.com/QWED-AI/qwed-a2a/issues/120) Rate limits are
  keyed on the authenticated sender.
  - New per-sender limit across all receivers,
    `TrustBoundary(max_sender_requests_per_minute=...)`, which defaults to
    `max_requests_per_minute` (60). Before, each (sender, receiver) pair
    started with a full bucket, so a caller switching `receiver_agent_id`
    on every request was never limited and grew the bucket map.
    **Behaviour change:** a sender that sends more than 60 messages a
    minute in total across several receivers is now limited; raise
    `max_sender_requests_per_minute` if that is expected.
  - New `InterceptorConfig` fields `max_requests_per_minute` (default 60)
    and `max_sender_requests_per_minute` (default `None`, meaning the pair
    limit), both integers from 1 to 1,000,000. They set the limits of the
    `TrustBoundary` the interceptor builds, so the HTTP gateway can be
    tuned with `configure_interceptor()`. A `trust_boundary` passed in
    explicitly keeps its own limits.
  - A refused request consumes no tokens, allocates no bucket and no longer
    keeps a bucket from idle eviction.
  - New `intercept(..., authenticated_sender=...)` keyword. The HTTP
    endpoint passes the API key's agent. The interceptor then works on its
    own copy of the message, so a caller changing its object mid-request
    cannot change the signed sender. Library callers that omit it are
    logged as unauthenticated, at most once a minute per interceptor. An
    invalid value (empty, over 256 characters, control characters) raises
    `ValueError`.
- fastapi 0.168.3 and starlette 1.11.2 (SNYK-PYTHON-FASTAPI-23787148,
  SNYK-PYTHON-STARLETTE-24583851, SNYK-PYTHON-STARLETTE-24633707). httpx is a
  dev extra with no released fix for CVE-2026-142228; `.snyk` ignores that
  finding until 2027-03-19.
- [#121](https://github.com/QWED-AI/qwed-a2a/issues/121) Trust rejections
  from the interceptor and `/a2a/intercept` no longer say which check
  failed. Every refusal (blocklists, allowlist, sender and receiver scopes,
  expired grants, rate limit) returns the same reason,
  `Trust boundary violation: communication not permitted`, so the reason no
  longer discloses scope details, the configured rate limit or which list a
  sender is on. The specific cause is logged as a warning with the trace
  ID. Whether a message is allowed or blocked is still visible to the
  caller. `TrustBoundary.evaluate()` still returns the detailed reason to
  library code.
- [#33](https://github.com/QWED-AI/qwed-a2a/issues/33) `max_payload_size_bytes`
  is now enforced (it was declared but never read).
  - `POST /a2a/intercept` rejects bodies over the limit + 64 KiB envelope
    allowance with **413** before buffering or parsing (Content-Length fast
    path plus a streaming cap for chunked bodies). It is built into the
    router's route class, so no middleware wiring is needed.
  - `intercept()` returns `blocked` (engine `size_limit`) for payloads whose
    compact UTF-8 JSON exceeds the limit, before trust evaluation or any
    engine runs; this also covers library callers.
  - The code guard blocks code over 256 KiB before `ast.parse`.
- [#122](https://github.com/QWED-AI/qwed-a2a/issues/122) Engines run off the
  event loop on a dedicated thread pool under a wall-clock budget, new config
  `engine_timeout_seconds` (default 5 s; greater than 0, at most 60 s). A run
  that exceeds it fails closed with `error` (engine `engine_timeout`); health,
  metrics, JWKS and other intercepts stay responsive while an engine is busy.
  In-flight runs are capped (4 running + 32 waiting); beyond that a run fails
  closed at once with `error` (engine `engine_busy`). New
  `A2AVerificationInterceptor.close()` releases the pool at shutdown.
- [#119](https://github.com/QWED-AI/qwed-a2a/issues/119) Code guard resolves
  receivers through every binding a name may have, so re-bindings of blocked
  calls no longer get a `heuristic_pass` (`import os as o; o.system()`,
  `x = os` chains of any length or order, `s = os.system`,
  `from posix import system as s`, `e = eval`, `g = getattr`, annotated,
  walrus and tuple-unpacking bindings). Also blocked: `posix` / `nt` /
  `builtins` / `__builtins__` receivers, `os` exec/spawn/posix_spawn/startfile,
  star imports from those modules, `getattr` on a dangerous module (constant or
  runtime-chosen name), and `builtins.__dict__[`. Remaining blocklist gaps are
  documented; a clean scan stays a non-admissible `heuristic_pass`.
- [#133](https://github.com/QWED-AI/qwed-a2a/issues/133) `TrustBoundary` is
  thread-safe: every public method runs under a re-entrant instance lock.
  Concurrent threads sharing an interceptor could admit a pair past its rate
  limit (non-atomic token-bucket update) or fail with
  `RuntimeError: dictionary changed size during iteration` during eviction.

### Breaking

- Python 3.11 or later is required, so installs on Python 3.10 fail. Every
  fastapi and starlette release that fixes the Security findings above requires
  Python 3.11, and Python 3.10 reached its end of life in October 2026.
- [#13](https://github.com/QWED-AI/qwed-a2a/issues/13) `forwarded` verdict
  renamed to `verified`, and the logic guard no longer returns it.
  - The finance guard's pass is now `verified` (wire value `"verified"` in
    the HTTP verdict and the attestation `verdict` claim). It is the only
    admissible verdict (`ADMISSIBLE_VERDICTS`).
  - The logic guard's no-contradiction result is now `heuristic_pass`
    (not admissible): string matching cannot detect semantic or homoglyph
    contradictions, so it is not proof. Contradictions are still `blocked`.
  - `/a2a/metrics` reports `total_verified`; `total_forwarded` is kept as a
    deprecated alias with the same count.

#### Migration

1. Gate on `verdict.admissible` (or `A2ACryptoService.is_admissible(claims)`
   for attestations) instead of comparing status strings.
2. If you compare strings, replace `"forwarded"` with `"verified"`.
   `VerdictStatus.FORWARDED` still works in Python: it is an alias of
   `VerdictStatus.VERIFIED`.
3. If you relied on logic assertions being admitted, they now return
   `heuristic_pass` and are not admissible — add your own policy for them.
4. Mixed-version deploys: upgraded readers still parse the legacy value
   `"forwarded"` as `verified` (attestation claims, HTTP verdicts), so
   tokens from 0.3.x issuers keep verifying. 0.3.x readers accept the new
   `"verified"` claim at the signature/claims layer (0.3.x does not
   validate the verdict value), but a 0.3.x consumer whose admission check
   compares the claim to `"forwarded"` will deny new tokens — fail closed —
   until it applies step 1 or 2. Upgrade consumers before, or together
   with, issuers. The alias and the legacy value will be removed in a
   future minor release.

## [0.3.0] — 2026-09-13

Security-hardening release since 0.2.0. No new verification engines; three
behavioral security changes plus dependency refresh.

### Security

- [#106](https://github.com/QWED-AI/qwed-a2a/pull/106) Authenticate
  `/a2a/intercept` via per-agent API keys (`QWED_A2A_API_KEYS`). The key's
  agent identity overrides the body-declared `sender_agent_id` for trust,
  rate limiting, telemetry, and the attestation JWT. Missing, unknown, or
  unconfigured keys fail closed with 401. No anonymous access.
- [#108](https://github.com/QWED-AI/qwed-a2a/pull/108) Peer-issuer key
  resolution for cross-deployment attestation. Register trusted issuers via
  `QWED_A2A_TRUSTED_ISSUERS` (or an explicit `trusted_issuers` mapping);
  unknown issuers, kid mismatches, and deployment mismatches fail closed.
  Default stays local-only — sharing one private key across deployments is
  never required and never works.
- [#109](https://github.com/QWED-AI/qwed-a2a/pull/109) JTI registry lifecycle
  (fixes #85): issuance vs consumption split. Signing records `trace_id` in
  a per-instance issuance record (duplicate `trace_id` raises `ValueError`)
  without consuming a replay slot, so the issuer can verify its own tokens.
  Consumption registry is process-local by default — share one registry
  object across in-process instances, or inject an out-of-process store
  implementing the replay contract, for multi-worker protection. Retention
  covers each token's full lifetime (TTL + strict iat/exp envelope).

### Breaking

- `AgentMessage.signature` field removed (dead field — tamper detection
  lives in the JWT `sub` payload hash, not a sender-supplied string).
- `/a2a/intercept` now requires `X-API-Key`. Deployments upgrading from
  0.2.0 must set `QWED_A2A_API_KEYS` or every request gets 401.

### Dependencies

- `cryptography` upper bound `<50.0.0` → `<51.0.0` (currently 50.0.1).
- Refresh: pydantic 2.13.5, fastapi 0.141.1, sentry-sdk 2.68.1,
  starlette 1.6.0, click 8.5.0, typing-inspection 0.4.4, idna 3.19,
  pytest 9.1.1, plus remaining test/CI pin updates (see `requirements.txt`).

## [0.2.0] — 2026-07-27

First public release of qwed-a2a.

### Features

- [#59](https://github.com/QWED-AI/qwed-a2a/pull/59) Add CodSpeed continuous performance benchmarking
- [#60](https://github.com/QWED-AI/qwed-a2a/pull/60) Add community files, CI configs, PyPI publish workflow, and badges
- [#1](https://github.com/QWED-AI/qwed-a2a/pull/1) Bootstrap base architecture and security orchestrations
- [#2](https://github.com/QWED-AI/qwed-a2a/pull/2) Implement A2A verification interceptor with crypto, trust boundary, telemetry, and full test suite

### Fixes

#### Security & Trust

- [#20](https://github.com/QWED-AI/qwed-a2a/pull/20) Remove trusted-agent verification bypass (closes #5)
- [#21](https://github.com/QWED-AI/qwed-a2a/pull/21) Fail closed without attestations
- [#25](https://github.com/QWED-AI/qwed-a2a/pull/25) GENERAL/DATA_QUERY passthrough returns UNVERIFIABLE (closes #6)
- [#26](https://github.com/QWED-AI/qwed-a2a/pull/26) JWT replay prevention — validity 24h→5min, jti registry, context binding (closes #8)
- [#27](https://github.com/QWED-AI/qwed-a2a/pull/27) CodeGuard AST+heuristic dual-layer scan (closes #9)
- [#29](https://github.com/QWED-AI/qwed-a2a/pull/29) Replace ephemeral key generation with persistent QWED_A2A_SIGNING_KEY_PEM
- [#30](https://github.com/QWED-AI/qwed-a2a/pull/30) Scoped, expiring, revocable trust entries
- [#32](https://github.com/QWED-AI/qwed-a2a/pull/32) Enforce sender must be trusted for communication
- [#40](https://github.com/QWED-AI/qwed-a2a/pull/40) Empty finance/logic payload returns UNVERIFIABLE (closes #10)
- [#41](https://github.com/QWED-AI/qwed-a2a/pull/41) Add AttestationContext binding to verify_attestation (closes #14)
- [#57](https://github.com/QWED-AI/qwed-a2a/pull/57) Fix 5 materially false claims in README about current code behavior

#### CI & Tooling

- [#4](https://github.com/QWED-AI/qwed-a2a/pull/4) Harden CI/CD pipelines with SHA-pinned GitHub Actions
- [#23](https://github.com/QWED-AI/qwed-a2a/pull/23) Add SonarCloud, Snyk SAST, and Codecov — fix blocking lint
- [#24](https://github.com/QWED-AI/qwed-a2a/pull/24) Add statuses: write permission to sonar.yml for PR decoration
- [#42](https://github.com/QWED-AI/qwed-a2a/pull/42) Remove unused qwed-finance/qwed-ucp, add upper bounds, add lockfile (closes #37)
- [#43](https://github.com/QWED-AI/qwed-a2a/pull/43) Add dependabot.yml for pip and GitHub Actions (closes #36)
- [#58](https://github.com/QWED-AI/qwed-a2a/pull/58) Make Snyk a blocking security gate

### Maintenance

- [#3](https://github.com/QWED-AI/qwed-a2a/pull/3) Add comprehensive README with architecture, engines, and ecosystem overview
- [#44](https://github.com/QWED-AI/qwed-a2a/pull/44) Bump Mergifyio/gha-mergify-ci from 6 to 24
- [#45](https://github.com/QWED-AI/qwed-a2a/pull/45) Bump SonarSource/sonarqube-scan-action from 4.2.1 to 8.2.1
- [#46](https://github.com/QWED-AI/qwed-a2a/pull/46) Bump actions/checkout from 4.1.7 to 7.0.1
- [#47](https://github.com/QWED-AI/qwed-a2a/pull/47) Bump github/codeql-action/init from 3.35.1 to 4.37.3
- [#48](https://github.com/QWED-AI/qwed-a2a/pull/48) Bump github/codeql-action/upload-sarif from 3.35.1 to 4.37.3
- [#49](https://github.com/QWED-AI/qwed-a2a/pull/49) Bump pydantic from 2.12.5 to 2.13.4
- [#50](https://github.com/QWED-AI/qwed-a2a/pull/50) Bump cryptography from 48.0.1 to 49.0.0
- [#51](https://github.com/QWED-AI/qwed-a2a/pull/51) Bump pytest-asyncio from 1.3.0 to 1.4.0
- [#53](https://github.com/QWED-AI/qwed-a2a/pull/53) Bump sentry-sdk from 2.52.0 to 2.66.1
- [#54](https://github.com/QWED-AI/qwed-a2a/pull/54) Bump pygments from 2.19.2 to 2.20.0
- [#55](https://github.com/QWED-AI/qwed-a2a/pull/55) Bump pytest from 9.0.1 to 9.0.3
- [#56](https://github.com/QWED-AI/qwed-a2a/pull/56) Bump idna from 3.11 to 3.15
- [#61](https://github.com/QWED-AI/qwed-a2a/pull/61) Update QWED Security badge in README.md
