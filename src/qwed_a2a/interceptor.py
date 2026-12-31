"""
QWED A2A Verification Interceptor.

The core pipeline that intercepts, verifies, and either forwards or blocks
payloads sent between autonomous agents using the A2A protocol.

This is the [QWED Core] module — all inter-agent messages flow through here.
"""

import ast
import asyncio
import contextvars
import json
import re
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any, ClassVar

from qwed_a2a.protocol.schema import (
    AgentMessage,
    InterceptorConfig,
    PayloadType,
    VerdictStatus,
    VerificationVerdict,
)
from qwed_a2a.security.crypto import HAS_CRYPTO, A2ACryptoService
from qwed_a2a.security.trust_boundary import TrustBoundary
from qwed_a2a.utils.telemetry import logger, record_intercept, trace_intercept

# Invisible code points stripped from logic claims before comparison (#86):
# Default_Ignorable_Code_Point members outside category Cf (variation
# selectors, Hangul fillers, ...) — Cf itself is matched by category.
_IGNORABLE_NON_CF = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2060-\u206f\u3164"
    "\ufe00-\ufe0f\uffa0\ufff0-\ufff8\U000e0000-\U000e0fff]"
)
# Engine threads per interceptor (#122). Engines are CPU-bound under the
# GIL, so more threads add no throughput; the pool only keeps engine work
# off the event loop.
_ENGINE_WORKERS = 4
# Engine runs allowed to wait for a thread. Running + waiting runs are
# capped, so a stalled pool cannot accumulate queued messages without bound;
# beyond the cap a run is refused at once (fail closed).
_ENGINE_QUEUE = 32
# The only reason a caller sees for a trust rejection (#121). Blocklist,
# allowlist, scope and rate-limit rejections all read the same, so a caller
# cannot map the trust policy; the specific cause goes to the server log.
TRUST_REJECTION_REASON = "Trust boundary violation: communication not permitted"

# At most one "unauthenticated sender" warning per interceptor per minute.
_UNAUTHENTICATED_WARN_INTERVAL = 60.0


class _EngineBusyError(Exception):
    """Every engine slot (running or queued) is taken; the run was refused."""


class _EngineTimeoutError(Exception):
    """The engine run exceeded engine_timeout_seconds (not an engine-raised
    TimeoutError, which is reported like any other engine exception)."""


# ASCII control characters that are not whitespace (NUL, BEL, DEL, ...).
# 0x09-0x0D and 0x1C-0x1F are deliberately absent: str.isspace() is True
# for them, so str.split() already turns them into word separators.
_ASCII_INVISIBLE = dict.fromkeys((*range(0x09), *range(0x0E, 0x1C), 0x7F))


_Binding = tuple[str, "str | None"]  # (module, member-or-None)
# Names under which the builtins module is reachable without an import.
_BUILTINS_MODULES = frozenset({"builtins", "__builtins__"})
# getattr reached as a builtin, as builtins.getattr or __builtins__.getattr.
_GETATTR_BINDINGS = frozenset((module, "getattr") for module in _BUILTINS_MODULES)


class _Bindings:
    """Every dangerous module or member each name may be bound to (#119).

    Follows `import os as o`, `from posix import system as s` and simple
    re-bindings: `x = os`, `y = x`, `s = os.system`, `e = eval`,
    `g = getattr`, annotated (`x: T = os`), walrus (`(x := os)`) and
    same-length tuple unpacking (`a, b = os, 1`).

    Deliberately flow- and scope-insensitive: a name keeps EVERY binding it
    is given anywhere (a later `x = builtins` does not erase `x = os`), and
    dangerous builtin names always keep their builtin meaning. The
    over-approximation fails closed. Propagation is a worklist over
    assignment edges, so chains of any length and order resolve completely.

    Bounded: only members the scanner checks are kept (a dangerous method of
    the module, or getattr on a builtins module), so a name holds at most a
    few dozen bindings and propagation is linear in the number of
    assignments; `x = os.a0 ... os.a9999` cannot blow up the scan.
    """

    def __init__(
        self,
        receivers: dict[str, frozenset],
        implicit: dict[str, frozenset[_Binding]],
    ):
        self._receivers = receivers
        # What a name denotes with no assignment at all (read-only, shared).
        self._implicit = implicit
        self._values: dict[str, set[_Binding]] = {}
        # source name -> [(target name, attribute taken on the way or None)]
        self._edges: dict[str, list[tuple[str, str | None]]] = {}

    def add_import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname and alias.name in self._receivers:
                self._values.setdefault(alias.asname, set()).add((alias.name, None))

    def add_import_from(self, node: ast.ImportFrom) -> None:
        if node.module not in self._receivers:
            return
        for alias in node.names:
            if alias.name != "*" and self._tracked(node.module, alias.name):
                name = alias.asname or alias.name
                self._values.setdefault(name, set()).add((node.module, alias.name))

    def add_assignment(self, node: ast.AST) -> None:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                self._bind(target, node.value)
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value:
            self._bind(node.target, node.value)

    def _bind(self, target: ast.expr, value: ast.expr) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(
                target.elts
            ):
                for sub_target, sub_value in zip(target.elts, value.elts):
                    self._bind(sub_target, sub_value)
            return
        if not isinstance(target, ast.Name):
            return
        if isinstance(value, ast.Name):
            self._edges.setdefault(value.id, []).append((target.id, None))
        elif isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name):
            self._edges.setdefault(value.value.id, []).append((target.id, value.attr))

    def propagate(self) -> None:
        """Push every known binding along the assignment edges until no name
        gains a new one. Each (name, binding) pair is processed once."""
        work = [(name, b) for name in self._edges for b in self.values_of(name)]
        while work:
            source, binding = work.pop()
            for target, attr in self._edges.get(source, ()):
                new = self._follow(binding, attr)
                if new is None:
                    continue
                known = self._values.setdefault(target, set())
                if new not in known:
                    known.add(new)
                    work.append((target, new))

    def _tracked(self, module: str, member: str) -> bool:
        """Only members the scanner can act on are worth a binding."""
        if member == "getattr":
            return module in _BUILTINS_MODULES
        return member in self._receivers.get(module, frozenset())

    def _follow(self, binding: _Binding, attr: str | None) -> _Binding | None:
        """Binding of `target` after `target = source` (attr None) or
        `target = source.attr`; None when it leaves what is tracked."""
        if attr is None:
            return binding
        module, member = binding
        if member is not None or not self._tracked(module, attr):
            return None
        return (module, attr)

    @staticmethod
    def implicit_bindings(
        receivers: dict[str, frozenset], call_names: frozenset
    ) -> dict[str, frozenset[_Binding]]:
        """Dangerous module names denote themselves; dangerous builtins (and
        getattr) keep their builtin meaning even when re-bound somewhere."""
        implicit: dict[str, set[_Binding]] = {
            name: {(name, None)} for name in receivers
        }
        for name in (*call_names, "getattr"):
            implicit.setdefault(name, set()).add(("builtins", name))
        return {name: frozenset(b) for name, b in implicit.items()}

    def values_of(self, name: str) -> set[_Binding]:
        values = self._values.get(name)
        implicit = self._implicit.get(name, frozenset())
        return values | implicit if values else set(implicit)

    def resolve(self, expr: ast.expr) -> set[_Binding]:
        """Every binding `name` or `name.attr` may denote."""
        if isinstance(expr, ast.Name):
            return self.values_of(expr.id)
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            return {
                (module, expr.attr)
                for module, member in self.values_of(expr.value.id)
                if member is None
            }
        return set()


class A2AVerificationInterceptor:
    """
    Intercepts and verifies payloads sent between autonomous agents
    using the A2A communication protocol.

    Architecture:
        1. Validate incoming message schema (Pydantic)
        2. Enforce trust boundary (allowlist/blocklist/rate limit)
        3. Route payload to appropriate verification engine
        4. Sign the verdict with JWT attestation
        5. Return structured VerificationVerdict
    """

    def __init__(
        self,
        config: InterceptorConfig | None = None,
        crypto_service: A2ACryptoService | None = None,
        trust_boundary: TrustBoundary | None = None,
    ):
        self.config = config or InterceptorConfig()
        self.trust = trust_boundary or TrustBoundary(
            max_requests_per_minute=self.config.max_requests_per_minute,
            max_sender_requests_per_minute=self.config.max_sender_requests_per_minute,
            default_allow=False,
        )
        # Dedicated pool so engine runs never queue behind (or starve) other
        # users of the loop's default executor (#122).
        self._engine_executor = ThreadPoolExecutor(
            max_workers=_ENGINE_WORKERS, thread_name_prefix="qwed-a2a-engine"
        )
        self._engine_slots = threading.BoundedSemaphore(_ENGINE_WORKERS + _ENGINE_QUEUE)
        self._unauthenticated_warned_at: float | None = None
        self._unauthenticated_warn_lock = threading.Lock()

        # Sync trusted agents from configuration into the TrustBoundary allowlist
        if self.config.trusted_agents:
            for agent in self.config.trusted_agents:
                self.trust.trust_agent(agent)

        # Fail closed if the attestation stack is unavailable. Unsigned verdicts
        # would look operational while dropping QWED's core trust guarantee.
        if crypto_service is not None:
            self.crypto: A2ACryptoService = crypto_service
        elif HAS_CRYPTO:
            self.crypto = A2ACryptoService()
        else:
            raise RuntimeError(
                "QWED-A2A requires 'cryptography' and 'PyJWT' packages. "
                "Install with: pip install qwed-a2a. "
                "Operating without JWT attestations violates fail-closed policy."
            )

    def close(self) -> None:
        """Release the engine pool, e.g. from the application's shutdown hook.

        Call it only once no request can still use this interceptor (after
        in-flight intercepts have drained). Pending runs are not cancelled,
        and a running engine finishes in the background; an intercept that
        starts after ``close()`` fails closed with ERROR.
        """
        self._engine_executor.shutdown(wait=False)

    def _bind_sender(
        self, message: AgentMessage, authenticated_sender: str | None
    ) -> AgentMessage:
        """Bind the message to the authenticated sender, if one is given (#120).

        Without one, ``sender_agent_id`` is an unauthenticated claim: trust,
        rate limits and metrics are keyed on whatever the caller wrote, so a
        caller naming another agent spends that agent's budget. That is
        logged, at most once a minute per interceptor.
        """
        if authenticated_sender is None:
            now = time.monotonic()
            with self._unauthenticated_warn_lock:
                last = self._unauthenticated_warned_at
                warn = last is None or now - last >= _UNAUTHENTICATED_WARN_INTERVAL
                if warn:
                    self._unauthenticated_warned_at = now
            if warn:
                logger.warning(
                    "intercept() called without authenticated_sender: "
                    "sender_agent_id is unauthenticated, and trust, rate "
                    "limits and metrics are keyed on the caller's claim."
                )
            return message
        # Same rules as AgentMessage.sender_agent_id: model_copy skips them.
        if (
            not isinstance(authenticated_sender, str)
            or not 1 <= len(authenticated_sender) <= 256
            or any(ord(c) < 32 for c in authenticated_sender)
            or not authenticated_sender.strip()
        ):
            raise ValueError(
                "authenticated_sender must be a 1-256 character agent ID "
                "without control characters"
            )
        # Always a copy, even when the IDs already match: the caller keeps its
        # object across the engine await and could change the sender there.
        return message.model_copy(
            update={"sender_agent_id": authenticated_sender.strip()}
        )

    @trace_intercept
    async def intercept(
        self,
        message: AgentMessage,
        trace_id: str,
        *,
        authenticated_sender: str | None = None,
    ) -> VerificationVerdict:
        """
        Primary entrypoint: intercept and verify an agent message.

        Args:
            message: Validated AgentMessage to process.
            trace_id: Caller-provided deterministic trace ID for this intercept.
            authenticated_sender: The sender identity the caller has
                authenticated. It replaces ``message.sender_agent_id`` for
                trust, rate limiting, metrics and the attestation.

        Note on identity (#83, #120): over HTTP, the endpoint authenticates
        the caller and passes its agent as ``authenticated_sender``. Library
        callers that omit it are logged as unauthenticated; the body's
        ``sender_agent_id`` is then trusted as given, so they must not feed
        untrusted IDs.

        Returns:
            VerificationVerdict with status, attestation, and audit trace.
        """
        start_time = time.perf_counter()
        message = self._bind_sender(message, authenticated_sender)

        # --- Step 0: Enforce payload size (#33) ---
        # Over HTTP the router rejects oversized bodies before parsing; this
        # covers direct library callers and is defense in depth.
        limit = self.config.max_payload_size_bytes
        try:
            size = self._payload_size(message.payload)
        except (TypeError, ValueError, RecursionError):
            # Only reachable from library callers (HTTP payloads are parsed
            # JSON): circular, too deeply nested, or otherwise unserializable.
            # It cannot be measured or hashed, so it cannot be verified.
            verdict = self._build_verdict(
                trace_id=trace_id,
                status=VerdictStatus.UNVERIFIABLE,
                reason="Payload is not JSON-serializable; cannot verify",
                engine="size_limit",
                message=message,
            )
            self._record(verdict, message.sender_agent_id, start_time)
            return verdict
        if size > limit:
            reason = f"Payload is {size} bytes; max_payload_size_bytes={limit}"
            verdict = self._build_verdict(
                trace_id=trace_id,
                status=VerdictStatus.BLOCKED,
                reason=reason,
                engine="size_limit",
                message=message,
            )
            self._record(verdict, message.sender_agent_id, start_time)
            return verdict

        # --- Step 1: Enforce trust boundary ---
        allowed, rejection_reason = self.trust.evaluate(
            message.sender_agent_id,
            message.receiver_agent_id,
            payload_type=message.payload_type.value,
        )
        if not allowed:
            logger.warning(
                "Trust boundary rejection (trace_id=%s): %s",
                trace_id,
                rejection_reason,
            )
            verdict = self._build_verdict(
                trace_id=trace_id,
                status=VerdictStatus.BLOCKED,
                reason=TRUST_REJECTION_REASON,
                engine="trust_boundary",
                message=message,
            )
            self._record(verdict, message.sender_agent_id, start_time)
            return verdict

        # --- Step 2: Route to verification engine (off-loop, time-bounded) ---
        try:
            engine_result = await self._run_engine(message)
        except _EngineTimeoutError:
            # Verification did not complete within budget: fail closed (#122).
            timeout = self.config.engine_timeout_seconds
            logger.error(
                "Verification engine timed out after %ss (trace_id=%s) - fail closed",
                timeout,
                trace_id,
            )
            verdict = self._build_verdict(
                trace_id=trace_id,
                status=VerdictStatus.ERROR,
                reason=f"Verification engine timed out after {timeout}s - fail closed",
                engine="engine_timeout",
                message=message,
            )
            self._record(verdict, message.sender_agent_id, start_time)
            return verdict
        except _EngineBusyError:
            # Overloaded: refuse instead of queueing without bound (#122).
            logger.error(
                "Verification engine saturated (trace_id=%s) - fail closed", trace_id
            )
            verdict = self._build_verdict(
                trace_id=trace_id,
                status=VerdictStatus.ERROR,
                reason="Verification engines are saturated - fail closed",
                engine="engine_busy",
                message=message,
            )
            self._record(verdict, message.sender_agent_id, start_time)
            return verdict
        except Exception as exc:  # noqa: BLE001  # fail-closed: catch all engine errors
            # Always fail closed with a first-class ERROR (#38, #15): an engine
            # crash is neither a pass (VERIFIED) nor a content rejection
            # (BLOCKED). No config can turn it into a forward. Only the
            # exception type is surfaced — its message may echo payload data.
            exc_type = type(exc).__name__
            logger.error(
                "Verification engine error [%s] (trace_id=%s) - fail closed",
                exc_type,
                trace_id,
            )
            verdict = self._build_verdict(
                trace_id=trace_id,
                status=VerdictStatus.ERROR,
                reason=f"Verification engine raised {exc_type} - fail closed",
                engine="error_handler",
                message=message,
            )
            self._record(verdict, message.sender_agent_id, start_time)
            return verdict

        # --- Step 4: Build verdict from engine result ---
        if engine_result.get("status") == "unverifiable":
            verdict = self._build_verdict(
                trace_id=trace_id,
                status=VerdictStatus.UNVERIFIABLE,
                reason=engine_result.get("reason"),
                engine=engine_result["engine"],
                message=message,
                details=engine_result,
            )
        elif engine_result.get("status") == "heuristic_pass":
            verdict = self._build_verdict(
                trace_id=trace_id,
                status=VerdictStatus.HEURISTIC_PASS,
                reason=engine_result.get("reason"),
                engine=engine_result["engine"],
                message=message,
                details=engine_result,
            )
        elif engine_result["verified"]:
            verdict = self._build_verdict(
                trace_id=trace_id,
                status=VerdictStatus.VERIFIED,
                reason=None,
                engine=engine_result["engine"],
                message=message,
                details=engine_result,
            )
        else:
            verdict = self._build_verdict(
                trace_id=trace_id,
                status=VerdictStatus.BLOCKED,
                reason=(
                    f"QWED BLOCKED A2A TRANSFER: "
                    f"{engine_result.get('reason', 'Verification failed')} "
                    f"from {message.sender_agent_id}."
                ),
                engine=engine_result["engine"],
                message=message,
                details=engine_result,
            )

        self._record(verdict, message.sender_agent_id, start_time)
        return verdict

    async def _run_engine(self, message: AgentMessage) -> dict[str, Any]:
        """Run the engine on the dedicated pool under a wall-clock budget (#122).

        Keeps engine CPU off the event loop, so health, metrics, JWKS and
        other intercepts stay responsive during a slow verification. The
        caller's context (e.g. the Decimal context) is copied into the
        thread, as ``asyncio.to_thread`` does.

        Bounded: at most ``_ENGINE_WORKERS + _ENGINE_QUEUE`` runs are in
        flight (running or waiting for a thread); a slot is freed only when
        a worker is done with the job, so a stalled pool cannot pile up
        queued messages. Over the cap, ``_EngineBusyError`` is raised
        without submitting anything. A run abandoned by its caller (timeout
        or cancellation) is skipped if it has not started yet.

        Limits: a run that already started cannot be killed — it finishes
        in the background, holding its thread and slot. Long C calls that
        hold the GIL (``ast.parse``, regex) can still delay the loop; the
        payload and code size caps (#33) bound those.

        Raises ``_EngineTimeoutError`` when the budget is exceeded.
        """
        if not self._engine_slots.acquire(blocking=False):
            raise _EngineBusyError
        abandoned = threading.Event()
        context = contextvars.copy_context()

        def job() -> dict[str, Any] | None:
            try:
                if abandoned.is_set():
                    return None
                return context.run(self._route_to_engine, message)
            finally:
                self._engine_slots.release()

        try:
            work = self._engine_executor.submit(job)
        except BaseException:
            self._engine_slots.release()
            raise
        result = asyncio.wrap_future(work)

        def consume_late_error(done: "asyncio.Future[Any]") -> None:
            # After a timeout nobody awaits ``result``; read a late engine
            # error here so asyncio does not report it as never retrieved.
            # Type only — the message may echo payload data.
            if done.cancelled() or done.exception() is None:
                return
            if abandoned.is_set():
                logger.warning(
                    "Abandoned engine run raised %s after its caller gave up",
                    type(done.exception()).__name__,
                )

        result.add_done_callback(consume_late_error)
        try:
            # shield: a timeout must not cancel the pool future, or a
            # never-started job would skip its finally and leak its slot.
            return await asyncio.wait_for(
                asyncio.shield(result),
                timeout=self.config.engine_timeout_seconds,
            )
        except TimeoutError as exc:
            # From 3.11 asyncio.TimeoutError is the builtin TimeoutError, so an
            # engine that itself raised one lands here too: report that as the
            # engine error it is, not as the budget running out.
            if result.done() and not result.cancelled() and result.exception():
                raise
            raise _EngineTimeoutError from exc
        finally:
            abandoned.set()

    @staticmethod
    def _payload_size(payload: dict[str, Any]) -> int:
        """UTF-8 byte length of the payload's compact JSON form (#33).

        Compact and unescaped so it tracks what a client actually sends;
        surrogatepass so a lone surrogate in a string cannot crash the check.
        """
        encoded = json.dumps(
            payload, ensure_ascii=False, separators=(",", ":"), default=str
        )
        return len(encoded.encode("utf-8", "surrogatepass"))

    def _route_to_engine(self, message: AgentMessage) -> dict[str, Any]:
        """
        Route the message payload to the appropriate verification engine.

        Returns a dict with keys: verified (bool), engine (str), reason (str).
        """
        payload = message.payload
        payload_type = message.payload_type

        if (
            payload_type == PayloadType.FINANCIAL_TRANSACTION
            and self.config.enable_financial_verification
        ):
            return self._verify_financial(payload)

        if (
            payload_type == PayloadType.LOGIC_ASSERTION
            and self.config.enable_logic_verification
        ):
            return self._verify_logic(payload)

        if (
            payload_type == PayloadType.CODE_EXECUTION
            and self.config.enable_code_verification
        ):
            return self._verify_code(payload)

        # GENERAL and DATA_QUERY have no verification engine.
        # Returning verified=False with status=unverifiable ensures no
        # JWT is issued claiming the content was checked.
        return {
            "verified": False,
            "engine": "passthrough",
            "status": "unverifiable",
            "reason": "No verification engine available for this payload type",
        }

    def _verify_financial(self, payload: dict[str, Any]) -> dict[str, Any]:
        """
        Lightweight deterministic financial verification.

        Checks mathematical claims in the payload using Decimal arithmetic.
        All comparisons stay in Decimal to avoid floating-point precision loss.
        """
        err = self._validate_financial_payload(payload)
        if err is not None:
            return err

        data = payload["data"]
        claimed_total = data["claimed_total"]
        line_items = data["line_items"]

        # Sum line items with Decimal precision
        computed_total = Decimal(0)
        for item in line_items:
            computed_total += Decimal(str(item["amount"])) * Decimal(
                str(item.get("quantity", 1))
            )

        computed_total = computed_total.quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
        try:
            claimed_decimal = Decimal(str(claimed_total)).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
        except (InvalidOperation, TypeError, ValueError):
            return {
                "verified": False,
                "status": "unverifiable",
                "engine": "finance_guard",
                "reason": (
                    "FINANCIAL_TRANSACTION payload contains malformed field: "
                    "data.claimed_total must be a numeric value."
                ),
            }
        tolerance = Decimal("0.01")

        if abs(computed_total - claimed_decimal) > tolerance:
            return {
                "verified": False,
                "engine": "finance_guard",
                "reason": (
                    f"Mathematical hallucination detected: "
                    f"claimed_total={claimed_total}, computed_total={computed_total}"
                ),
                "computed_total": float(computed_total),
                "claimed_total": float(claimed_decimal),
            }

        return {
            "verified": True,
            "engine": "finance_guard",
            "reason": "Financial totals verified",
            "computed_total": float(computed_total),
        }

    def _validate_financial_payload(
        self, payload: dict[str, Any]
    ) -> dict[str, Any] | None:
        """
        Validate structure and types of a FINANCIAL_TRANSACTION payload.

        Returns an UNVERIFIABLE result dict if invalid, or None if the payload
        passes all structural and type checks.
        """
        data = payload.get("data", {})
        if not isinstance(data, dict):
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload missing required field: "
                "data must be a mapping for verification."
            )
        claimed_total = data.get("claimed_total")
        line_items = data.get("line_items", [])

        if not isinstance(line_items, list):
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload missing required field: "
                "data.line_items must be a list for verification."
            )

        if claimed_total is None:
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload missing required field: "
                "data.claimed_total must be present for verification."
            )

        try:
            dec_claimed = Decimal(str(claimed_total))
        except (InvalidOperation, TypeError, ValueError):
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload contains malformed field: "
                "data.claimed_total must be a numeric value."
            )
        if not dec_claimed.is_finite():
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload contains non-finite field: "
                "data.claimed_total must be a finite numeric value."
            )
        # Sign domain (#86): the arithmetic identity holds for negated
        # values, but this payload has no credit/debit convention, so a
        # negative total cannot be verified — fail closed, never forward.
        if dec_claimed < 0:
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload contains negative field: "
                "data.claimed_total must not be negative."
            )

        if not line_items:
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload missing required field: "
                "data.line_items must be present for verification."
            )

        for item in line_items:
            err = self._validate_line_item(item)
            if err is not None:
                return err
        return None

    def _validate_line_item(self, item: Any) -> dict[str, Any] | None:
        """
        Validate a single line item in a FINANCIAL_TRANSACTION payload.

        Returns an UNVERIFIABLE result dict if invalid, or None if the item
        passes all structural and type checks.
        """
        if not isinstance(item, dict):
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload contains malformed "
                "line item: each line item must be a mapping."
            )
        if "amount" not in item or item["amount"] is None:
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload contains incomplete "
                "line item: each line item must include a non-null amount."
            )
        if "quantity" in item and item["quantity"] is None:
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload contains incomplete "
                "line item: quantity must not be null."
            )
        try:
            dec_amount = Decimal(str(item["amount"]))
            dec_quantity = Decimal(str(item.get("quantity", 1)))
        except (InvalidOperation, TypeError, ValueError):
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload contains malformed "
                "line item: amount and quantity must be numeric values."
            )
        if not (dec_amount.is_finite() and dec_quantity.is_finite()):
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload contains non-finite "
                "line item: amount and quantity must be finite numeric values."
            )
        if dec_amount < 0 or dec_quantity < 0:
            return self._finance_unverifiable(
                "FINANCIAL_TRANSACTION payload contains negative "
                "line item: amount and quantity must not be negative."
            )
        return None

    def _finance_unverifiable(self, reason: str) -> dict[str, Any]:
        """Build a finance_guard UNVERIFIABLE result dict."""
        return {
            "verified": False,
            "status": "unverifiable",
            "engine": "finance_guard",
            "reason": reason,
        }

    def _verify_logic(self, payload: dict[str, Any]) -> dict[str, Any]:
        """
        Heuristic logic assertion check.

        Blocks direct contradictions (a claim both asserted and negated,
        after normalization). Finding none is a HEURISTIC_PASS, not
        VERIFIED (#13): string matching cannot see homoglyph variants or
        semantic contradictions ("paid" vs "unpaid"), so absence of a
        detected contradiction is not proof of consistency.
        """
        assertions = payload.get("assertions", [])

        if not isinstance(assertions, list):
            return {
                "verified": False,
                "status": "unverifiable",
                "engine": "logic_guard",
                "reason": (
                    "LOGIC_ASSERTION payload missing required field: "
                    "assertions must be a list for verification."
                ),
            }

        if not assertions:
            return {
                "verified": False,
                "status": "unverifiable",
                "engine": "logic_guard",
                "reason": (
                    "LOGIC_ASSERTION payload missing required field: "
                    "assertions list must be non-empty for verification."
                ),
            }

        # Check for direct contradictions (P and NOT P)
        positive_claims = set()
        negative_claims = set()

        for assertion in assertions:
            if not isinstance(assertion, dict):
                return {
                    "verified": False,
                    "status": "unverifiable",
                    "engine": "logic_guard",
                    "reason": (
                        "LOGIC_ASSERTION payload contains malformed "
                        "assertion entry: each assertion must be a mapping."
                    ),
                }
            claim = assertion.get("claim")
            key = self._normalize_claim(claim) if isinstance(claim, str) else ""
            if not key:
                return {
                    "verified": False,
                    "status": "unverifiable",
                    "engine": "logic_guard",
                    "reason": (
                        "LOGIC_ASSERTION payload contains incomplete "
                        "assertion entry: each assertion must include a non-empty string claim."
                    ),
                }
            negated = assertion.get("negated", False)
            # Strict bool (#86): the string "false" is truthy, so a lax
            # check would silently invert the claim's polarity.
            if not isinstance(negated, bool):
                return {
                    "verified": False,
                    "status": "unverifiable",
                    "engine": "logic_guard",
                    "reason": (
                        "LOGIC_ASSERTION payload contains malformed "
                        "assertion entry: negated must be a boolean."
                    ),
                }

            if negated:
                negative_claims.add(key)
            else:
                positive_claims.add(key)

        contradictions = sorted(positive_claims & negative_claims)

        if contradictions:
            return {
                "verified": False,
                "engine": "logic_guard",
                "reason": (
                    f"Logical contradiction detected: "
                    f"claims both asserted and negated: {contradictions}"
                ),
                "contradictions": contradictions,
            }

        return {
            "verified": False,
            "status": "heuristic_pass",
            "engine": "logic_guard",
            "reason": (
                "No direct contradictions found after normalization. This is "
                "a heuristic result — homoglyph variants and semantic "
                "contradictions are not detected."
            ),
        }

    # Largest code payload the code guard will parse (#33, #122).
    _MAX_CODE_BYTES: ClassVar[int] = 256 * 1024

    # ── AST dangerous node types ─────────────────────────────────────────────
    # Used by _verify_code_ast() for structural (not textual) analysis.
    # Matching is deterministic for the constructs it knows (formatting and
    # comments cannot hide them), but it is a blocklist: constructs outside
    # it are not seen (see the residual families below).
    _DANGEROUS_CALL_NAMES: frozenset = frozenset(
        {
            "eval",
            "exec",
            "compile",
            "__import__",
        }
    )
    # Process-execution functions of the os module and its platform backends.
    _OS_EXEC_FUNCS: ClassVar[frozenset] = frozenset(
        {
            "system",
            "popen",
            "startfile",
            "posix_spawn",
            "posix_spawnp",
            *(f"exec{s}" for s in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")),
            *(f"spawn{s}" for s in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")),
        }
    )
    # Maps known dangerous module names to the specific method names that are
    # dangerous when called on that module. This is intentionally scoped to
    # (receiver, method) pairs to avoid false positives:
    #   thread.run()     — safe, receiver is not subprocess/os
    #   client.call()    — safe, receiver is not subprocess/os
    #   subprocess.run() — dangerous, receiver IS subprocess
    # Receivers are resolved through every binding a name may have (#119,
    # see _Bindings): `import os as o; o.system()`, `x = os; x.system()`,
    # `s = os.system; s()`, `from posix import system as s; s()`, annotated,
    # walrus and tuple-unpacking assignments, and aliases of getattr.
    # Known residual families (a blocklist over arbitrary code cannot be
    # sound, which is why a clean scan is only HEURISTIC_PASS): subscript
    # callees (`[eval][0]()`), modules reached through objects
    # (`sys.modules['os']`), bindings made by for/with/function arguments or
    # attributes of other objects, and unlisted side-effecting modules
    # (shutil, pickle, runpy, code, socket).
    _DANGEROUS_RECEIVER_METHODS: ClassVar[dict[str, frozenset]] = {
        "subprocess": frozenset(
            {"run", "Popen", "call", "check_output", "check_call", "popen"}
        ),
        "os": _OS_EXEC_FUNCS,
        "posix": _OS_EXEC_FUNCS,
        "nt": _OS_EXEC_FUNCS,
        "builtins": _DANGEROUS_CALL_NAMES,
        "__builtins__": _DANGEROUS_CALL_NAMES,
    }
    # Bindings every name has before any assignment (built once).
    _IMPLICIT_BINDINGS: ClassVar[dict[str, frozenset]] = _Bindings.implicit_bindings(
        _DANGEROUS_RECEIVER_METHODS, _DANGEROUS_CALL_NAMES
    )
    # Dangerous module import names (caught at ast.Import / ast.ImportFrom level)
    _DANGEROUS_IMPORTS: frozenset = frozenset(
        {
            "subprocess",
            "importlib",
            "ctypes",
            "pty",
        }
    )

    # ── Regex patterns as secondary heuristic layer ───────────────────────────
    # Catch obfuscation patterns that survive AST parsing: encoded strings,
    # getattr-based lookups, and dynamic attribute construction.
    _DANGEROUS_PATTERNS: ClassVar[dict[str, re.Pattern]] = {
        "getattr_builtin": re.compile(
            r"""getattr\s*\(\s*(?:__builtins__|builtins)\s*""", re.IGNORECASE
        ),
        "builtins_dict_access": re.compile(
            r"""\b(?:__builtins__|builtins)\s*\.\s*__dict__\s*\[""", re.IGNORECASE
        ),
        "base64_exec": re.compile(
            r"""(?:base64\s*\.\s*b64decode|b64decode)\s*\(""", re.IGNORECASE
        ),
        "dynamic_import": re.compile(r"""__import__\s*\(""", re.IGNORECASE),
        "os_system": re.compile(r"""\bos\.system\s*\(""", re.IGNORECASE),
        "os_popen": re.compile(r"""\bos\.popen\s*\(""", re.IGNORECASE),
    }

    @staticmethod
    def _normalize_claim(claim: str) -> str:
        """Canonical comparison key for a logic claim (#86).

        Invisible characters (format chars like zero-width space and BOM,
        other default-ignorables like variation selectors, and non-space
        control chars) are dropped FIRST — left in place they block NFKC
        composition (e + zero-width space + combining acute would never
        become "é").
        Then NFKC folds compatibility forms, casefold handles case (NFKC
        again, since casefold can denormalize), and whitespace runs
        collapse to one space. The key is idempotent over every code
        point. Cross-script homoglyphs are out of scope for string matching.
        """
        if claim.isascii():
            # Fast path: NFKC is the identity on ASCII and casefold == lower.
            # isprintable() is False only when a control char (tab and
            # newline included) is present, so translate is usually skipped.
            if not claim.isprintable():
                claim = claim.translate(_ASCII_INVISIBLE)
            return " ".join(claim.lower().split())
        text = _IGNORABLE_NON_CF.sub("", claim)
        text = "".join(
            ch
            for ch in text
            if not (
                unicodedata.category(ch) == "Cf"
                or (unicodedata.category(ch) == "Cc" and not ch.isspace())
            )
        )
        text = unicodedata.normalize("NFKC", text)
        text = unicodedata.normalize("NFKC", text.casefold())
        return " ".join(text.split())

    def _verify_code(self, payload: dict[str, Any]) -> dict[str, Any]:
        """
        Heuristic code security scan: AST structural analysis + regex patterns.

        Important: this is a heuristic scan, NOT deterministic verification.
        A HEURISTIC_PASS result means no known dangerous constructs were found —
        it does NOT mean the code is safe. Obfuscated or novel attack patterns
        may not be detected.

        Analysis layers (run in order):
          1. AST parse — catches direct dangerous calls and imports
             structurally, before any text-level obfuscation can hide them
          2. Regex scan — secondary heuristic for dynamic access patterns
             (getattr(__builtins__,...), base64-encoded payloads, etc.)

        Returns HEURISTIC_PASS when no threats found, BLOCKED when any found.
        """
        code = payload.get("code", "")

        if not code:
            return {
                "verified": False,
                "status": "heuristic_pass",
                "engine": "code_guard",
                "reason": "No code to analyze",
            }

        # Source must be text: ast.parse also accepts bytes, which would
        # bypass the sub-cap below. JSON payloads only carry strings.
        if not isinstance(code, str):
            return {
                "verified": False,
                "status": "unverifiable",
                "engine": "code_guard",
                "reason": "CODE_EXECUTION payload code must be a string.",
            }

        # Code sub-cap (#33, #122): ast.parse amplifies heap ~140-250x, so
        # even code inside max_payload_size_bytes can exhaust a small worker.
        # Too large to analyse safely means cannot verify: fail closed.
        if len(code.encode("utf-8", "surrogatepass")) > self._MAX_CODE_BYTES:
            return {
                "verified": False,
                "engine": "code_guard",
                "reason": (
                    f"Code exceeds the {self._MAX_CODE_BYTES}-byte analysis "
                    "limit — cannot verify"
                ),
            }

        # ── Layer 1: AST structural analysis ──────────────────────────────────
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            # Unparseable code could indicate obfuscation or raw bytecode;
            # fail closed — do not forward what we cannot analyse.
            return {
                "verified": False,
                "engine": "code_guard",
                "reason": f"Code failed AST parsing — cannot verify: {exc}",
            }

        ast_threats = self._scan_ast_threats(tree)
        if ast_threats:
            return {
                "verified": False,
                "engine": "code_guard",
                "reason": (
                    f"Dangerous constructs detected via AST analysis: "
                    f"{', '.join(ast_threats)}"
                ),
                "threats": ast_threats,
                "analysis": "ast",
            }

        # ── Layer 2: Regex heuristic scan ─────────────────────────────────────
        regex_threats = self._scan_regex_threats(code)
        if regex_threats:
            return {
                "verified": False,
                "engine": "code_guard",
                "reason": (
                    f"Suspicious patterns detected via heuristic scan: "
                    f"{', '.join(regex_threats)}"
                ),
                "threats": regex_threats,
                "analysis": "regex",
            }

        # ── Both layers clean — heuristic pass, not verified ──────────────────
        return {
            "verified": False,
            "status": "heuristic_pass",
            "engine": "code_guard",
            "reason": (
                "AST analysis and heuristic scan found no known dangerous constructs. "
                "This is a heuristic result — novel or deeply obfuscated attack "
                "patterns may not be detected."
            ),
            "analysis": "ast+regex",
        }

    def _scan_ast_threats(self, tree: ast.AST) -> list[str]:
        """Collect threats from an AST tree: dangerous calls and imports."""
        calls: list[ast.Call] = []
        threats: list[str] = []
        bindings = _Bindings(self._DANGEROUS_RECEIVER_METHODS, self._IMPLICIT_BINDINGS)
        for node in ast.walk(tree):  # single pass over the tree
            if isinstance(node, ast.Call):
                calls.append(node)
            elif isinstance(node, ast.Import):
                threats.extend(self._scan_ast_import(node))
                bindings.add_import(node)
            elif isinstance(node, ast.ImportFrom) and node.module:
                threats.extend(self._scan_ast_import_from(node))
                bindings.add_import_from(node)
            else:
                bindings.add_assignment(node)
        bindings.propagate()
        for call in calls:
            threats.extend(self._scan_ast_call(call, bindings))
        return threats

    def _scan_ast_call(self, node: ast.Call, bindings: "_Bindings") -> list[str]:
        """Detect dangerous function calls in a single AST Call node."""
        func = node.func
        # Direct dangerous calls: eval(...), exec(...), compile(...). Always
        # flagged: a local re-binding elsewhere cannot hide the builtin.
        if isinstance(func, ast.Name) and func.id in self._DANGEROUS_CALL_NAMES:
            return [f"call:{func.id}()"]
        # Receiver-scoped calls, resolved through every binding the callee
        # may have: subprocess.run(...), o.system(...) with `import os as o`,
        # s(...) with `s = os.system`. Only known dangerous receivers are
        # blocked; legitimate .run()/.call() on other objects stay clean.
        targets = bindings.resolve(func)
        threats = sorted(
            f"call:{module}.{member}()"
            for module, member in targets
            if member in self._DANGEROUS_RECEIVER_METHODS.get(module, frozenset())
        )
        if targets & _GETATTR_BINDINGS:
            threats.extend(self._scan_getattr_call(node, bindings))
        return threats

    def _scan_getattr_call(self, node: ast.Call, bindings: "_Bindings") -> list[str]:
        """getattr(os, "system") or getattr(os, name) on a dangerous module,
        through any alias of getattr."""
        if len(node.args) < 2:
            return []
        attr = node.args[1]
        constant = isinstance(attr, ast.Constant) and isinstance(attr.value, str)
        threats = []
        for module, member in bindings.resolve(node.args[0]):
            if member is not None:
                continue
            if not constant:
                # Attribute chosen at runtime on a dangerous module: cannot be
                # bounded by a blocklist, so fail closed.
                threats.append(f"call:getattr({module}, <dynamic>)")
            elif attr.value in self._DANGEROUS_RECEIVER_METHODS.get(
                module, frozenset()
            ):
                threats.append(f"call:getattr({module}, {attr.value!r})")
        return sorted(threats)

    def _scan_ast_import(self, node: ast.Import) -> list[str]:
        """Detect dangerous module imports in a single AST Import node."""
        return [
            f"import:{alias.name.split('.')[0]}"
            for alias in node.names
            if alias.name.split(".")[0] in self._DANGEROUS_IMPORTS
        ]

    def _scan_ast_import_from(self, node: ast.ImportFrom) -> list[str]:
        """Detect threats in a single AST ImportFrom node."""
        threats: list[str] = []
        root = node.module.split(".")[0]
        if root in self._DANGEROUS_IMPORTS:
            threats.append(f"import:{root}")
        methods = self._DANGEROUS_RECEIVER_METHODS.get(node.module)
        if methods is not None:
            for alias in node.names:
                # `from os import *` binds every dangerous member unseen (#119).
                if alias.name == "*" or alias.name in methods:
                    threats.append(f"import:{node.module}.{alias.name}")
        return threats

    def _scan_regex_threats(self, code: str) -> list[str]:
        """Collect threats from the regex heuristic layer."""
        return [
            label
            for label, pattern in self._DANGEROUS_PATTERNS.items()
            if pattern.search(code)
        ]

    def _build_verdict(
        self,
        trace_id: str,
        status: VerdictStatus,
        reason: str | None,
        engine: str,
        message: AgentMessage,
        details: dict[str, Any] | None = None,
    ) -> VerificationVerdict:
        """Build a VerificationVerdict, signing with JWT unless status is UNVERIFIABLE.

        UNVERIFIABLE verdicts intentionally carry no attestation — issuing a
        signed JWT for unverified content would be a false cryptographic claim.
        """
        attestation_jwt = None

        # UNVERIFIABLE — no JWT (no verification ran, issuing one would be false)
        # All other statuses (VERIFIED, BLOCKED, HEURISTIC_PASS, ERROR) get
        # signed JWTs; ERROR declares verdict_status="error", never "verified".
        # HEURISTIC_PASS JWTs declare verdict_status="heuristic_pass" in their
        # claims so downstream consumers know they received a heuristic result,
        # not a deterministic verification proof.
        if status != VerdictStatus.UNVERIFIABLE:
            try:
                payload_hash = A2ACryptoService.payload_hash(message.payload)
                attestation_jwt = self.crypto.sign_verdict(
                    trace_id=trace_id,
                    verdict_status=status.value,
                    engine=engine,
                    sender_id=message.sender_agent_id,
                    receiver_id=message.receiver_agent_id,
                    payload_hash=payload_hash,
                )
            except Exception as exc:
                logger.error("Failed to sign attestation: %s", exc)
                raise RuntimeError(
                    "Failed to sign attestation; refusing to return an unsigned verdict"
                ) from exc

            if not attestation_jwt:
                raise RuntimeError(
                    "sign_verdict returned an empty token — refusing to emit unsigned verdict"
                )

        return VerificationVerdict(
            status=status,
            reason=reason,
            audit_trace_id=trace_id,
            attestation_jwt=attestation_jwt,
            engine_used=engine,
            details=details,
        )

    def _record(
        self,
        verdict: VerificationVerdict,
        sender_id: str,
        start_time: float,
    ) -> None:
        """Record telemetry for this intercept."""
        latency_ms = (time.perf_counter() - start_time) * 1000
        record_intercept(
            status=verdict.status,
            engine=verdict.engine_used,
            sender_id=sender_id,
            latency_ms=latency_ms,
        )
        logger.info(
            "A2A Intercept [%s] %s -> engine=%s (%.1fms)",
            verdict.audit_trace_id,
            verdict.status.value.upper(),
            verdict.engine_used,
            latency_ms,
        )
