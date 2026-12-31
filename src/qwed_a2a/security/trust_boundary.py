"""
QWED A2A Trust Boundary Enforcement.

Implements zero-trust execution isolation for inter-agent communication.
Manages agent allowlists, blocklists, and token-bucket rate limiting
(per sender and per pair) with automatic eviction of idle buckets.
"""

import functools
import json
import math
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass, field

from qwed_a2a.utils.telemetry import logger

# CodeQL wants sanitization before logging identifiers that come from env vars.
# Agent IDs in QWED are opaque — redact them so the original value is unrecoverable.


def _redact(agent_id: str) -> str:
    """Return a log-safe, minimally-identifying representation of an agent id."""
    if not agent_id:
        return "<empty>"
    if len(agent_id) <= 4:
        return "****"
    return f"{agent_id[:2]}***{agent_id[-2:]}"


def _snapshot(scope: Iterable[str] | None) -> frozenset[str] | None:
    """Immutable copy of a trust scope (None means unrestricted)."""
    return None if scope is None else frozenset(scope)


def _locked(method):
    """Run a TrustBoundary method under the instance lock (#133).

    The boundary is shared by every request on an interceptor; threaded
    callers (sync frameworks, admin threads calling trust/revoke) must not
    interleave the read-modify-write of token buckets or the dict scans
    and deletes of eviction.
    """

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


@dataclass
class TokenBucket:
    """Token-bucket rate limiter for one sender or one agent pair."""

    tokens: float
    capacity: float
    refill_rate: float  # tokens per second
    last_refill: float = 0.0

    def available(self, now: float) -> float:
        """Tokens available at ``now``, refill included, without consuming."""
        elapsed = now - self.last_refill
        if elapsed <= 0.0:
            return self.tokens
        return min(self.capacity, self.tokens + elapsed * self.refill_rate)

    def spend(self, available: float, now: float) -> None:
        """Take one token, given ``available(now)`` (>= 1) from the caller."""
        self.tokens = available - 1.0
        self.last_refill = now

    def consume(self, now: float) -> bool:
        """
        Try to consume one token. Returns True if allowed, False if rate-limited.

        A refused attempt leaves the bucket untouched (#120): it neither
        refreshes ``last_refill`` (so failed traffic cannot keep a bucket
        from idle eviction) nor changes the refill arithmetic.
        """
        tokens = self.available(now)
        if tokens < 1.0:
            return False
        self.spend(tokens, now)
        return True


@dataclass
class TrustEntry:
    """Scoped, expiring trust grant for a single agent."""

    agent_id: str
    # Immutable: the boundary snapshots scopes at grant time, so a caller
    # mutating its own set later cannot change authorization outside the
    # boundary's lock (#133).
    allowed_receivers: frozenset[str] | None = None
    allowed_payload_types: frozenset[str] | None = None
    valid_until: float | None = None
    granted_by: str = "config"
    granted_at: float = field(default_factory=time.time)

    def is_valid(self, now: float) -> bool:
        return self.valid_until is None or now <= self.valid_until

    def allows(self, receiver: str, payload_type: str, now: float) -> bool:
        if not self.is_valid(now):
            return False
        if (
            self.allowed_receivers is not None
            and receiver not in self.allowed_receivers
        ):
            return False
        return (
            self.allowed_payload_types is None
            or payload_type in self.allowed_payload_types
        )


class TrustBoundary:
    """
    Zero-trust boundary for Agent-to-Agent communication.

    Trust is **directional**: only explicitly trusted senders may
    initiate communication. An untrusted sender cannot reach any
    receiver, even if the receiver is trusted. This prevents
    "name-dropping" attacks where an untrusted agent names a trusted
    receiver to bypass the allowlist gate.

    The allowlist gate is bypassed when `default_allow=True` (permissive
    mode), but scope restrictions on individual TrustEntry records are
    always enforced regardless of `default_allow`.
    """

    def __init__(
        self,
        max_requests_per_minute: int = 60,
        default_allow: bool = False,
        max_sender_requests_per_minute: int | None = None,
    ):
        """
        Args:
            max_requests_per_minute: Limit for each (sender, receiver) pair.
            default_allow: Skip the sender allowlist (permissive mode).
            max_sender_requests_per_minute: Limit on a sender's total traffic
                across all receivers (#120). Defaults to
                ``max_requests_per_minute``.
        """
        self.max_requests_per_minute = max_requests_per_minute
        self.max_sender_requests_per_minute = (
            max_requests_per_minute
            if max_sender_requests_per_minute is None
            else max_sender_requests_per_minute
        )
        self.default_allow = default_allow
        # Re-entrant: load_from_env calls trust_agent while holding it.
        self._lock = threading.RLock()

        # Agent-level controls
        self._blocked_agents: set[str] = set()
        self._trusted_agents: dict[str, TrustEntry] = {}

        # Pair-level controls
        self._blocked_pairs: set[tuple[str, str]] = set()

        # Token-bucket rate limiting per agent pair, and per sender across
        # all its receivers, so rotating receiver IDs cannot reset the limit.
        self._rate_limits: dict[tuple[str, str], TokenBucket] = {}
        self._sender_limits: dict[str, TokenBucket] = {}

        # Eviction threshold: remove idle buckets after this many seconds
        self._eviction_ttl: float = 300.0  # 5 minutes
        self._last_eviction: float = -float("inf")
        self._last_trust_eviction_mono: float = -float("inf")

    @_locked
    def block_agent(self, agent_id: str) -> None:
        """Add an agent to the global blocklist."""
        self._blocked_agents.add(agent_id)
        self._trusted_agents.pop(agent_id, None)
        logger.warning("Agent blocked: agent=%s", _redact(agent_id))

    @_locked
    def trust_agent(
        self,
        agent_id: str,
        allowed_receivers: Iterable[str] | None = None,
        allowed_payload_types: Iterable[str] | None = None,
        valid_until: float | None = None,
        granted_by: str = "config",
    ) -> None:
        """Grant scoped, expiring trust to an agent.

        Scopes are copied into frozensets: later changes to the caller's
        collections do not alter the grant.
        """
        entry = TrustEntry(
            agent_id=agent_id,
            allowed_receivers=_snapshot(allowed_receivers),
            allowed_payload_types=_snapshot(allowed_payload_types),
            valid_until=valid_until,
            granted_by=granted_by,
        )
        self._trusted_agents[agent_id] = entry
        self._blocked_agents.discard(agent_id)
        logger.info(
            "Trust granted: receivers=%s types=%s until=%s by=%s",
            "scoped" if allowed_receivers else "any",
            "scoped" if allowed_payload_types else "any",
            "expires" if valid_until else "process-lifetime",
            granted_by,
        )

    @_locked
    def revoke_agent(self, agent_id: str, revoked_by: str = "operator") -> bool:
        """Revoke trust for an agent at runtime. Returns True if agent was trusted."""
        if agent_id in self._trusted_agents:
            del self._trusted_agents[agent_id]
            logger.warning(
                "Trust revoked: agent=%s revoked_by=%s",
                _redact(agent_id),
                revoked_by,
            )
            return True
        return False

    @_locked
    def block_pair(self, sender_id: str, receiver_id: str) -> None:
        """Block a specific agent-to-agent communication pair."""
        self._blocked_pairs.add((sender_id, receiver_id))

    @_locked
    def unblock_pair(self, sender_id: str, receiver_id: str) -> None:
        """Unblock a specific agent pair."""
        self._blocked_pairs.discard((sender_id, receiver_id))

    @_locked
    def is_trusted(self, agent_id: str, now: float | None = None) -> bool:
        """Check if an agent has a valid (non-expired) trust entry."""
        if now is None:
            now = time.time()
        entry = self._trusted_agents.get(agent_id)
        if entry is None:
            return False
        return entry.is_valid(now)

    def _evict_expired_trust(self, now: float) -> None:
        """Remove expired trust entries to prevent memory leaks."""
        mono = time.monotonic()
        if mono - self._last_trust_eviction_mono < 60.0:
            return
        self._last_trust_eviction_mono = mono
        expired = [
            aid
            for aid, entry in self._trusted_agents.items()
            if not entry.is_valid(now)
        ]
        for aid in expired:
            del self._trusted_agents[aid]
        if expired:
            logger.info("Trust expired: count=%d", len(expired))

    def _evict_cold_buckets(self, now: float) -> None:
        """Remove token buckets for pairs and senders idle beyond the TTL.

        A bucket refills completely within 60 s, so evicting it after the
        longer TTL never hands back tokens it would not already have.
        """
        if now - self._last_eviction < 60.0:
            return
        self._last_eviction = now
        for buckets in (self._rate_limits, self._sender_limits):
            cold = [
                key
                for key, bucket in buckets.items()
                if now - bucket.last_refill > self._eviction_ttl
            ]
            for key in cold:
                del buckets[key]

    @staticmethod
    def _new_bucket(per_minute: int, now: float) -> TokenBucket:
        return TokenBucket(
            tokens=float(per_minute),
            capacity=float(per_minute),
            refill_rate=per_minute / 60.0,
            last_refill=now,
        )

    @staticmethod
    def _sender_scope_blocks(entry, receiver_id, payload_type):
        """True if sender entry exists and its scope rejects the communication.

        Checks both allowed_receivers and allowed_payload_types independent of validity.
        """
        if entry is None:
            return False
        if (
            entry.allowed_receivers is not None
            and receiver_id not in entry.allowed_receivers
        ):
            return True
        return (
            payload_type is not None
            and entry.allowed_payload_types is not None
            and payload_type not in entry.allowed_payload_types
        )

    @staticmethod
    def _receiver_scope_blocks(entry, sender_id, payload_type):
        """True if receiver entry exists and its scope rejects the communication.

        Checks allowed_receivers (sender allowlist) and allowed_payload_types.
        On a receiver entry, allowed_receivers means 'senders permitted to reach
        this receiver' — the operator's intent when configuring inbound restrictions.
        """
        if entry is None:
            return False
        if (
            entry.allowed_receivers is not None
            and sender_id not in entry.allowed_receivers
        ):
            return True
        return (
            payload_type is not None
            and entry.allowed_payload_types is not None
            and payload_type not in entry.allowed_payload_types
        )

    @staticmethod
    def _nullify_if_expired(entry, now):
        """Return None if entry is expired, otherwise entry unchanged."""
        if entry is not None and not entry.is_valid(now):
            return None
        return entry

    def _check_trust(
        self,
        sender_id: str,
        receiver_id: str,
        payload_type: str | None,
        now: float,
        enforce_allowlist: bool = True,
    ) -> tuple[bool, str] | None:
        """Check trust entries for sender/receiver. Returns rejection tuple or None.

        QWED deterministic philosophy: expired = non-existent.
        When a trust grant expires, ALL its properties (including scope) expire.
        An expired agent is treated identically to a never-trusted agent.
        If you need persistent scope restrictions, use valid_until=None (process
        lifetime) instead of setting an expiry.

        Trust is directional:
          - Sender MUST be explicitly trusted to initiate communication.
          - Receiver trust alone does NOT open the gate for untrusted senders.
          - The allowlist gate runs BEFORE the receiver scope check so that
            untrusted senders receive a consistent error message regardless
            of the receiver's scope configuration (prevents info disclosure).
          - Sender scope runs first (safe for untrusted senders — None entry
            always passes), then allowlist, then receiver scope.

        Args:
            enforce_allowlist: If True, reject when sender is not in the trust
                allowlist. Scope is always enforced regardless of this flag.
        """
        sender_entry = self._trusted_agents.get(sender_id)
        receiver_entry = self._trusted_agents.get(receiver_id)

        # Nullify expired entries FIRST — expired = non-existent.
        sender_entry = self._nullify_if_expired(sender_entry, now)
        receiver_entry = self._nullify_if_expired(receiver_entry, now)

        # Sender scope: safe for untrusted senders — None entry returns False.
        if self._sender_scope_blocks(sender_entry, receiver_id, payload_type):
            return (
                False,
                f"Sender '{_redact(sender_id)}' trust scope does not allow this communication",
            )

        # Allowlist gate: run before receiver scope to prevent info disclosure
        # (untrusted senders get a consistent message regardless of receiver config).
        if enforce_allowlist and sender_entry is None:
            return (
                False,
                f"Sender '{_redact(sender_id)}' is not in the trust allowlist",
            )

        # Receiver scope: only reached by trusted senders or default_allow=True.
        if self._receiver_scope_blocks(receiver_entry, sender_id, payload_type):
            return (
                False,
                f"Receiver '{_redact(receiver_id)}' trust scope rejects this communication",
            )

        return None

    @_locked
    def evaluate(
        self, sender_id: str, receiver_id: str, payload_type: str | None = None
    ) -> tuple[bool, str | None]:
        """Evaluate whether a sender->receiver communication is allowed.

        Trust is directional: the sender must be explicitly trusted when
        default_allow=False. Scope restrictions on both sender and receiver
        entries are always enforced.

        Args:
            sender_id: The agent sending the message.
            receiver_id: The agent receiving the message.
            payload_type: Optional payload type for scope checking.

        Returns:
            Tuple of (is_allowed, rejection_reason).
        """
        now = time.time()

        # Blocklist checks (fast path, no trust needed)
        # Note: _evict_expired_trust is called AFTER _check_trust so that expired
        # scope-restricted entries remain inspectable during the trust decision.
        if sender_id in self._blocked_agents:
            return False, f"Sender '{_redact(sender_id)}' is globally blocked"

        if receiver_id in self._blocked_agents:
            return False, f"Receiver '{_redact(receiver_id)}' is globally blocked"

        # Check pair-level block
        pair = (sender_id, receiver_id)
        if pair in self._blocked_pairs:
            return False, (
                f"Communication pair {_redact(sender_id)}"
                f"->{_redact(receiver_id)} is blocked"
            )

        # Trust decision BEFORE rate-limit allocation (prevents map spray).
        # Scope restrictions are always enforced — even when default_allow=True, an
        # agent with a scoped trust entry should still be limited by that scope.
        # The sender-allowlist check is only applied when default_allow=False.
        result = self._check_trust(
            sender_id,
            receiver_id,
            payload_type,
            now,
            enforce_allowlist=not self.default_allow,
        )
        if result is not None:
            return result

        # Evict expired trust entries AFTER the trust decision, so that expired
        # scope-restricted entries remain inspectable during _check_trust.
        self._evict_expired_trust(now)

        # Token-bucket rate limiting (only reached by allowed pairs).
        # Both the sender's total and the pair must have a token; a refused
        # request consumes neither, and a new bucket is stored only once a
        # request succeeds, so refused traffic allocates no state (#120).
        now_mono = time.monotonic()
        self._evict_cold_buckets(now_mono)

        sender_bucket = self._sender_limits.get(sender_id)
        new_sender = sender_bucket is None
        if new_sender:
            sender_bucket = self._new_bucket(
                self.max_sender_requests_per_minute, now_mono
            )
        sender_tokens = sender_bucket.available(now_mono)
        if sender_tokens < 1.0:
            return False, (
                f"Sender rate limit exceeded for {_redact(sender_id)}: "
                f"{self.max_sender_requests_per_minute}/minute"
            )

        pair_bucket = self._rate_limits.get(pair)
        new_pair = pair_bucket is None
        if new_pair:
            pair_bucket = self._new_bucket(self.max_requests_per_minute, now_mono)
        pair_tokens = pair_bucket.available(now_mono)
        if pair_tokens < 1.0:
            return False, (
                f"Rate limit exceeded for {_redact(sender_id)}"
                f"->{_redact(receiver_id)}: "
                f"{self.max_requests_per_minute}/minute"
            )

        sender_bucket.spend(sender_tokens, now_mono)
        pair_bucket.spend(pair_tokens, now_mono)
        if new_sender:
            self._sender_limits[sender_id] = sender_bucket
        if new_pair:
            self._rate_limits[pair] = pair_bucket
        return True, None

    _SKIP = object()

    @property
    @_locked
    def trusted_agent_count(self) -> int:
        """Return the number of currently trusted (non-expired) agents."""
        return self._count_trusted_agents(time.time())

    def _count_trusted_agents(self, now: float) -> int:
        """Count entries valid at the given time."""
        return sum(1 for e in self._trusted_agents.values() if e.is_valid(now))

    def _load_json_entries(self, env_value: str, granted_by: str) -> bool:
        """Parse and load trust entries from a JSON array string. Returns success."""
        try:
            entries = json.loads(env_value)
        except json.JSONDecodeError:
            logger.error("Failed to parse QWED_A2A_TRUSTED_AGENTS as JSON")
            return False
        count = 0
        for item in entries:
            if self._load_json_entry(item, granted_by):
                count += 1
        return count > 0

    @staticmethod
    def _parse_valid_until(raw):
        """Parse and validate valid_until from raw JSON value. Returns (value, skip).

        Returns (None, False) when raw is None (no expiry).
        Returns (None, True) when the value is invalid and the entry should be skipped.
        """
        if raw is None:
            return None, False
        if isinstance(raw, (int, float)) and not isinstance(raw, bool):
            if not math.isfinite(raw):
                logger.error("Skipping entry with non-finite valid_until")
                return None, True
            return raw, False
        if isinstance(raw, bool):
            logger.error("Skipping entry with non-numeric valid_until")
            return None, True
        try:
            val = float(raw)
        except (ValueError, TypeError):
            logger.error("Skipping entry with non-numeric valid_until")
            return None, True
        if not math.isfinite(val):
            logger.error("Skipping entry with non-finite valid_until")
            return None, True
        return val, False

    def _load_json_entry(self, item, granted_by: str) -> bool:
        """Parse and load a single JSON trust entry. Returns True if loaded."""
        if not isinstance(item, dict):
            logger.error("Skipping non-object entry in JSON trust list")
            return False
        raw_id = item.get("agent_id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            logger.error("Skipping entry with missing or non-string agent_id")
            return False
        agent_id = raw_id.strip()

        receivers = self._parse_scope_list(item.get("allowed_receivers"))
        if receivers is self._SKIP:
            return False
        types = self._parse_scope_list(item.get("allowed_payload_types"))
        if types is self._SKIP:
            return False

        valid_until, skip = self._parse_valid_until(item.get("valid_until"))
        if skip:
            return False

        self.trust_agent(
            agent_id=agent_id,
            allowed_receivers=receivers,
            allowed_payload_types=types,
            valid_until=valid_until,
            granted_by=granted_by,
        )
        return True

    def _parse_scope_list(self, raw):
        """Validate and convert a scope list. Returns set, None, or _SKIP."""
        if raw is None:
            return None
        if not isinstance(raw, list):
            logger.error("Skipping entry: scope field must be a list")
            return self._SKIP
        if not raw:
            logger.error("Skipping entry: scope list must not be empty")
            return self._SKIP
        if not all(isinstance(v, str) for v in raw):
            logger.error("Skipping entry: scope list contains non-string values")
            return self._SKIP
        return set(raw)

    @_locked
    def load_from_env(self, env_value: str, granted_by: str = "env") -> None:
        """Load scoped trust entries from a JSON or comma-separated env var.

        Supports both formats:
          - Simple:  "agent-a,agent-b" (backward compat, no scope)
          - JSON:    '[{"agent_id":"agent-a","allowed_receivers":["x"]}]'
        """
        if not env_value:
            return

        stripped = env_value.strip()

        if stripped.startswith("["):
            self._load_json_entries(stripped, granted_by)
            return

        if stripped.startswith("{"):
            logger.error(
                "Skipping QWED_A2A_TRUSTED_AGENTS: JSON object is not supported, use an array"
            )
            return

        try:
            json.loads(stripped)
        except json.JSONDecodeError:
            pass
        else:
            logger.error(
                "Skipping QWED_A2A_TRUSTED_AGENTS: JSON value must be an array"
            )
            return

        for part in stripped.split(","):
            agent_id = part.strip()
            if agent_id:
                self.trust_agent(agent_id=agent_id, granted_by=granted_by)
