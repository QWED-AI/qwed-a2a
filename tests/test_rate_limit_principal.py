"""
Rate limits are keyed on the authenticated principal (#120).

- A sender's total traffic is capped across all receivers, so rotating
  ``receiver_agent_id`` no longer hands out a fresh, full bucket.
- A refused request consumes no tokens, allocates no bucket and does not
  keep a bucket from idle eviction.
- One principal's flood never touches another principal's budget, and a
  caller cannot spend another agent's budget by naming it in the body.
- Library calls without ``authenticated_sender`` are logged as
  unauthenticated.
"""

import json
import logging
import sys
import threading

import jwt as pyjwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from qwed_a2a.interceptor import A2AVerificationInterceptor
from qwed_a2a.protocol import endpoints as ep
from qwed_a2a.protocol.schema import (
    AgentMessage,
    InterceptorConfig,
    PayloadType,
    VerdictStatus,
)
from qwed_a2a.security import trust_boundary as trust_module
from qwed_a2a.security.trust_boundary import TokenBucket, TrustBoundary
from qwed_a2a.utils.telemetry import get_metrics

VICTIM = "treasury-agent"
ATTACKER = "procurement-agent"
PEER = "settlement-agent"
LIMIT = 60


class FakeClock:
    """Stands in for the ``time`` module inside trust_boundary."""

    def __init__(self):
        self.wall = 1_800_000_000.0
        self.mono = 10_000.0

    def time(self):
        return self.wall

    def monotonic(self):
        return self.mono

    def advance(self, seconds):
        self.wall += seconds
        self.mono += seconds


@pytest.fixture
def clock(monkeypatch):
    fake = FakeClock()
    monkeypatch.setattr(trust_module, "time", fake)
    return fake


def _boundary(pair_limit=LIMIT, **kwargs) -> TrustBoundary:
    tb = TrustBoundary(
        max_requests_per_minute=pair_limit, default_allow=False, **kwargs
    )
    tb.trust_agent(VICTIM)
    tb.trust_agent(ATTACKER)
    return tb


def _allowed(tb, sender, receiver):
    return tb.evaluate(sender, receiver, payload_type="general")[0]


class TestTokenBucket:
    def test_refused_attempt_leaves_bucket_untouched(self):
        bucket = TokenBucket(
            tokens=0.0, capacity=60.0, refill_rate=1.0, last_refill=100.0
        )
        assert bucket.consume(100.5) is False
        assert bucket.tokens == 0.0
        assert bucket.last_refill == 100.0
        # The half second was not lost: one full token at t=101.
        assert bucket.consume(101.0) is True
        assert bucket.last_refill == 101.0

    def test_refused_attempts_do_not_slow_refill(self):
        bucket = TokenBucket(
            tokens=0.0, capacity=60.0, refill_rate=1.0, last_refill=0.0
        )
        refused = sum(not bucket.consume(t / 10) for t in range(1, 10))
        assert refused == 9
        assert bucket.consume(1.0) is True

    def test_clock_going_backwards_adds_no_tokens(self):
        bucket = TokenBucket(
            tokens=0.0, capacity=60.0, refill_rate=1.0, last_refill=100.0
        )
        assert bucket.consume(40.0) is False
        assert bucket.available(40.0) == 0.0


class TestSenderCap:
    def test_default_sender_cap_matches_pair_limit(self):
        assert (
            TrustBoundary(max_requests_per_minute=7).max_sender_requests_per_minute == 7
        )

    def test_explicit_sender_cap(self):
        tb = TrustBoundary(max_requests_per_minute=7, max_sender_requests_per_minute=70)
        assert tb.max_sender_requests_per_minute == 70

    def test_burst_drain_on_one_pair(self, clock):
        tb = _boundary()
        assert all(_allowed(tb, ATTACKER, PEER) for _ in range(LIMIT))
        assert not _allowed(tb, ATTACKER, PEER)

    def test_receiver_rotation_hits_sender_cap(self, clock):
        """The bypass from the issue comment: a fresh receiver per request
        used to get a fresh, full bucket every time."""
        tb = _boundary()
        results = [_allowed(tb, ATTACKER, f"rx-{i}") for i in range(LIMIT * 5)]
        assert sum(results) == LIMIT
        assert all(results[:LIMIT])

    @pytest.mark.parametrize(
        "variant",
        [
            lambda i: f"Rx-{i}",  # case
            lambda i: f"rx_{i}",  # separator
            lambda i: f"rx{i}",  # glued
            lambda i: f"rx-{i}s",  # inflection
            lambda i: f"rx\t{i}",  # tab
            lambda i: f"rx-{i}\u200b",  # zero-width space
            lambda i: f"\u0440x-{i}",  # Cyrillic er
            lambda i: f"\uff52x-{i}",  # fullwidth r
            lambda i: "x" * (256 - len(str(i))) + str(i),  # max length
        ],
    )
    def test_receiver_variants_share_the_sender_cap(self, clock, variant):
        tb = _boundary()
        results = [_allowed(tb, ATTACKER, variant(i)) for i in range(LIMIT + 20)]
        assert sum(results) == LIMIT

    def test_refused_requests_allocate_no_buckets(self, clock):
        tb = _boundary()
        for i in range(LIMIT * 10):
            _allowed(tb, ATTACKER, f"rx-{i}")
        assert len(tb._rate_limits) == LIMIT
        assert set(tb._sender_limits) == {ATTACKER}

    def test_pair_refusal_does_not_spend_sender_budget(self, clock):
        tb = _boundary(pair_limit=2, max_sender_requests_per_minute=10)
        assert _allowed(tb, ATTACKER, PEER)
        assert _allowed(tb, ATTACKER, PEER)
        assert not any(_allowed(tb, ATTACKER, PEER) for _ in range(50))
        # 8 of the sender's 10 tokens are left for other receivers.
        assert sum(_allowed(tb, ATTACKER, f"rx-{i}") for i in range(20)) == 8

    def test_sender_refusal_does_not_spend_pair_budget(self, clock):
        tb = _boundary(max_sender_requests_per_minute=2)
        assert _allowed(tb, ATTACKER, "rx-a")
        assert _allowed(tb, ATTACKER, "rx-b")
        assert not any(_allowed(tb, ATTACKER, PEER) for _ in range(50))
        assert (ATTACKER, PEER) not in tb._rate_limits
        clock.advance(60)
        assert _allowed(tb, ATTACKER, PEER)
        assert tb._rate_limits[(ATTACKER, PEER)].tokens == LIMIT - 1

    def test_sender_budget_refills(self, clock):
        tb = _boundary()
        for i in range(LIMIT):
            assert _allowed(tb, ATTACKER, f"rx-{i}")
        assert not _allowed(tb, ATTACKER, "rx-next")
        clock.advance(1.0)
        assert _allowed(tb, ATTACKER, "rx-next")
        assert not _allowed(tb, ATTACKER, "rx-next-2")

    def test_zero_limit_refuses_everything(self, clock):
        tb = TrustBoundary(max_requests_per_minute=0, default_allow=True)
        assert not _allowed(tb, ATTACKER, PEER)
        assert tb._rate_limits == {}
        assert tb._sender_limits == {}

    def test_rejected_by_trust_allocates_nothing(self, clock):
        tb = _boundary()
        for i in range(100):
            assert not _allowed(tb, f"stranger-{i}", PEER)
        assert tb._rate_limits == {}
        assert tb._sender_limits == {}


class TestIsolation:
    def test_one_senders_flood_does_not_block_another(self, clock):
        tb = _boundary()
        for _ in range(LIMIT * 3):
            _allowed(tb, ATTACKER, PEER)
        assert all(_allowed(tb, VICTIM, PEER) for _ in range(LIMIT))

    def test_sustained_flood_does_not_starve_victim(self, clock):
        """The issue's repro shape: the attacker sprays at 4 req/s over two
        receivers for 180 s; the victim sends one payment every 5 s."""
        tb = _boundary()
        victim_results = []
        for tick in range(180 * 4):
            _allowed(tb, ATTACKER, PEER if tick % 2 else VICTIM)
            if tick % 20 == 0:
                victim_results.append(_allowed(tb, VICTIM, PEER))
            clock.advance(0.25)
        assert len(victim_results) == 36
        assert all(victim_results)

    @pytest.mark.parametrize(
        "lookalike",
        [
            "Treasury-Agent",
            "treasury_agent",
            "treasuryagent",
            "treasury-agents",
            "treasury-agent\u200b",
            "tr\u0435asury-agent",  # Cyrillic ie
            "\uff54reasury-agent",  # fullwidth t
        ],
    )
    def test_lookalike_sender_does_not_drain_victim(self, clock, lookalike):
        tb = TrustBoundary(max_requests_per_minute=LIMIT, default_allow=True)
        for _ in range(LIMIT * 2):
            _allowed(tb, lookalike, PEER)
        assert all(_allowed(tb, VICTIM, PEER) for _ in range(LIMIT))


class TestEviction:
    def test_cold_sender_buckets_are_evicted(self, clock):
        tb = _boundary()
        _allowed(tb, ATTACKER, PEER)
        clock.advance(tb._eviction_ttl + 61)
        _allowed(tb, VICTIM, PEER)
        assert ATTACKER not in tb._sender_limits
        assert (ATTACKER, PEER) not in tb._rate_limits

    def test_refused_attempts_do_not_keep_bucket_hot(self, clock):
        tb = _boundary()
        for i in range(LIMIT):
            _allowed(tb, ATTACKER, f"rx-{i}")
        last = tb._sender_limits[ATTACKER].last_refill
        for _ in range(30):
            clock.advance(0.01)
            assert not _allowed(tb, ATTACKER, "rx-more")
        assert tb._sender_limits[ATTACKER].last_refill == last


def _message(sender=VICTIM, receiver=PEER) -> AgentMessage:
    return AgentMessage(
        sender_agent_id=sender,
        receiver_agent_id=receiver,
        payload_type=PayloadType.GENERAL,
        payload={"msg": "pay invoice 42"},
    )


@pytest.mark.asyncio
class TestLibraryMode:
    async def test_authenticated_sender_overrides_body(self, crypto_service, clock):
        tb = _boundary()
        interceptor = A2AVerificationInterceptor(
            crypto_service=crypto_service, trust_boundary=tb
        )
        message = _message(sender=VICTIM)
        verdict = await interceptor.intercept(
            message, trace_id="t_bind", authenticated_sender=ATTACKER
        )
        assert verdict.status == VerdictStatus.UNVERIFIABLE
        assert message.sender_agent_id == VICTIM  # caller's object untouched
        assert set(tb._sender_limits) == {ATTACKER}
        assert dict(get_metrics().by_sender) == {ATTACKER: 1}

    async def test_spoofing_caller_cannot_drain_victim(self, crypto_service, clock):
        tb = _boundary()
        interceptor = A2AVerificationInterceptor(
            crypto_service=crypto_service, trust_boundary=tb
        )
        for i in range(LIMIT * 2):
            await interceptor.intercept(
                _message(sender=VICTIM),
                trace_id=f"t_{i}",
                authenticated_sender=ATTACKER,
            )
        verdict = await interceptor.intercept(
            _message(sender=VICTIM), trace_id="t_victim", authenticated_sender=VICTIM
        )
        assert verdict.status == VerdictStatus.UNVERIFIABLE
        assert get_metrics().by_sender[ATTACKER] == LIMIT * 2
        assert get_metrics().by_sender[VICTIM] == 1

    async def test_padded_authenticated_sender_is_stripped(self, crypto_service, clock):
        tb = _boundary()
        interceptor = A2AVerificationInterceptor(
            crypto_service=crypto_service, trust_boundary=tb
        )
        await interceptor.intercept(
            _message(), trace_id="t_pad", authenticated_sender="  procurement-agent "
        )
        assert set(tb._sender_limits) == {ATTACKER}

    async def test_signed_verdict_carries_authenticated_sender(
        self, crypto_service, valid_financial_message
    ):
        tb = _boundary()
        interceptor = A2AVerificationInterceptor(
            crypto_service=crypto_service, trust_boundary=tb
        )
        body_sender = valid_financial_message.sender_agent_id
        verdict = await interceptor.intercept(
            valid_financial_message, trace_id="t_jwt", authenticated_sender=ATTACKER
        )
        assert verdict.status == VerdictStatus.VERIFIED
        claims = pyjwt.decode(
            verdict.attestation_jwt, options={"verify_signature": False}
        )
        assert claims["qwed_a2a"]["sender"] == ATTACKER
        assert valid_financial_message.sender_agent_id == body_sender

    async def test_caller_mutation_during_engine_does_not_reach_signing(
        self, crypto_service, valid_financial_message, monkeypatch
    ):
        """Even when the body already names the authenticated sender, the
        interceptor works on its own copy, so the caller changing its
        object mid-request changes nothing."""
        tb = _boundary()
        interceptor = A2AVerificationInterceptor(
            crypto_service=crypto_service, trust_boundary=tb
        )
        message = valid_financial_message.model_copy(
            update={"sender_agent_id": ATTACKER}
        )
        original = interceptor._verify_financial

        def mutate_then_verify(payload):
            message.sender_agent_id = VICTIM
            return original(payload)

        monkeypatch.setattr(interceptor, "_verify_financial", mutate_then_verify)
        verdict = await interceptor.intercept(
            message, trace_id="t_mut", authenticated_sender=ATTACKER
        )
        claims = pyjwt.decode(
            verdict.attestation_jwt, options={"verify_signature": False}
        )
        assert claims["qwed_a2a"]["sender"] == ATTACKER
        assert dict(get_metrics().by_sender) == {ATTACKER: 1}

    async def test_max_length_authenticated_sender_is_accepted(self, crypto_service):
        interceptor = A2AVerificationInterceptor(crypto_service=crypto_service)
        verdict = await interceptor.intercept(
            _message(), trace_id="t_max", authenticated_sender="x" * 256
        )
        assert verdict.status == VerdictStatus.BLOCKED  # untrusted, but valid

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "   ",
            "\t\n",
            "\tprocurement-agent",  # control characters, as AgentMessage
            "procurement-agent\n",
            "procurement\x00agent",
            "procurement\x1fagent",
            "x" * 257,
            42,
            b"agent",
            ["agent"],
        ],
    )
    async def test_invalid_authenticated_sender_raises(self, crypto_service, bad):
        interceptor = A2AVerificationInterceptor(crypto_service=crypto_service)
        message = _message()
        with pytest.raises(ValueError):
            await interceptor.intercept(
                message, trace_id="t_bad", authenticated_sender=bad
            )

    async def test_unauthenticated_call_is_logged_once_a_minute(
        self, crypto_service, caplog, monkeypatch
    ):
        from qwed_a2a import interceptor as interceptor_module

        now = [5_000.0]
        monkeypatch.setattr(interceptor_module.time, "monotonic", lambda: now[0])
        interceptor = A2AVerificationInterceptor(crypto_service=crypto_service)

        def warnings_logged():
            return sum(
                "without authenticated_sender" in r.getMessage() for r in caplog.records
            )

        with caplog.at_level(logging.WARNING):
            await interceptor.intercept(_message(), trace_id="t_u1")
            await interceptor.intercept(_message(), trace_id="t_u2")
            assert warnings_logged() == 1
            now[0] += 61
            await interceptor.intercept(_message(), trace_id="t_u3")
            assert warnings_logged() == 2

    async def test_authenticated_call_is_not_logged(self, crypto_service, caplog):
        interceptor = A2AVerificationInterceptor(crypto_service=crypto_service)
        with caplog.at_level(logging.WARNING):
            await interceptor.intercept(
                _message(), trace_id="t_a", authenticated_sender=VICTIM
            )
        assert not any(
            "without authenticated_sender" in r.getMessage() for r in caplog.records
        )


def test_unauthenticated_warning_is_once_across_threads(crypto_service, caplog):
    interceptor = A2AVerificationInterceptor(crypto_service=crypto_service)
    message = _message()
    start = threading.Barrier(16)
    previous = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)

    def call():
        start.wait()
        for _ in range(50):
            interceptor._bind_sender(message, None)

    try:
        with caplog.at_level(logging.WARNING):
            threads = [threading.Thread(target=call, daemon=True) for _ in range(16)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
    finally:
        sys.setswitchinterval(previous)
    assert not any(t.is_alive() for t in threads)
    warned = [
        r for r in caplog.records if "without authenticated_sender" in r.getMessage()
    ]
    assert len(warned) == 1


class TestConfig:
    def test_defaults(self):
        config = InterceptorConfig()
        assert config.max_requests_per_minute == 60
        assert config.max_sender_requests_per_minute is None

    def test_interceptor_builds_boundary_from_config(self, crypto_service):
        config = InterceptorConfig(
            max_requests_per_minute=10, max_sender_requests_per_minute=25
        )
        tb = A2AVerificationInterceptor(
            config=config, crypto_service=crypto_service
        ).trust
        assert tb.max_requests_per_minute == 10
        assert tb.max_sender_requests_per_minute == 25
        assert tb.default_allow is False

    def test_sender_limit_defaults_to_pair_limit(self, crypto_service):
        config = InterceptorConfig(max_requests_per_minute=10)
        tb = A2AVerificationInterceptor(
            config=config, crypto_service=crypto_service
        ).trust
        assert tb.max_sender_requests_per_minute == 10

    def test_explicit_boundary_wins(self, crypto_service):
        mine = TrustBoundary(max_requests_per_minute=3)
        config = InterceptorConfig(max_requests_per_minute=10)
        interceptor = A2AVerificationInterceptor(
            config=config, crypto_service=crypto_service, trust_boundary=mine
        )
        assert interceptor.trust is mine

    def test_gateway_reconfigure_applies_limits(self, monkeypatch):
        monkeypatch.delenv("QWED_A2A_TRUSTED_AGENTS", raising=False)
        ep.configure_interceptor(InterceptorConfig(max_sender_requests_per_minute=500))
        assert ep.get_interceptor().trust.max_sender_requests_per_minute == 500

    @pytest.mark.parametrize(
        "field", ["max_requests_per_minute", "max_sender_requests_per_minute"]
    )
    @pytest.mark.parametrize("value", [1, 1_000_000])
    def test_bounds_accepted(self, field, value):
        assert InterceptorConfig(**{field: value}).model_dump()[field] == value

    @pytest.mark.parametrize(
        "field", ["max_requests_per_minute", "max_sender_requests_per_minute"]
    )
    @pytest.mark.parametrize("value", [0, -1, 1_000_001, True, 1.5, 60.0, "60"])
    def test_bad_values_rejected(self, field, value):
        with pytest.raises(ValidationError):
            InterceptorConfig(**{field: value})

    def test_pair_limit_cannot_be_none(self):
        with pytest.raises(ValidationError):
            InterceptorConfig(max_requests_per_minute=None)


class TestHttp:
    @pytest.fixture
    def client(self, monkeypatch, clock):
        monkeypatch.delenv("QWED_A2A_TRUSTED_AGENTS", raising=False)
        monkeypatch.setenv(
            "QWED_A2A_API_KEYS",
            json.dumps({"key-victim": VICTIM, "key-attacker": ATTACKER}),
        )
        app = FastAPI()
        app.include_router(ep.router)
        client = TestClient(app)
        ep.get_interceptor().trust = _boundary()
        return client

    @staticmethod
    def _post(client, key=None, sender=VICTIM, receiver=PEER):
        headers = {"x-api-key": key} if key is not None else {}
        return client.post(
            "/a2a/intercept",
            json={
                "sender_agent_id": sender,
                "receiver_agent_id": receiver,
                "payload_type": "general",
                "payload": {"m": 1},
            },
            headers=headers,
        )

    @pytest.mark.parametrize(
        "key", [None, "", "key-unknown", "KEY-VICTIM", "key-victim "]
    )
    def test_anonymous_flood_never_touches_victim_bucket(self, client, key):
        for _ in range(LIMIT + 5):
            assert self._post(client, key=key).status_code == 401
        tb = ep.get_interceptor().trust
        assert tb._sender_limits == {}
        assert tb._rate_limits == {}
        assert self._post(client, key="key-victim").json()["status"] == "unverifiable"

    def test_spoofed_body_sender_spends_own_budget(self, client):
        for _ in range(LIMIT):
            assert (
                self._post(client, key="key-attacker").json()["status"]
                == "unverifiable"
            )
        assert self._post(client, key="key-attacker").json()["status"] == "blocked"
        assert self._post(client, key="key-victim").json()["status"] == "unverifiable"
        by_sender = get_metrics().by_sender
        assert by_sender[ATTACKER] == LIMIT + 1
        assert by_sender[VICTIM] == 1

    def test_receiver_rotation_over_http(self, client):
        statuses = [
            self._post(
                client, key="key-attacker", sender=ATTACKER, receiver=f"rx-{i}"
            ).json()["status"]
            for i in range(LIMIT + 3)
        ]
        assert statuses[:LIMIT] == ["unverifiable"] * LIMIT
        assert statuses[LIMIT:] == ["blocked"] * 3
