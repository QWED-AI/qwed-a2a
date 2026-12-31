"""
Trust rejections must not act as an enumeration oracle (#121).

Every trust rejection (unknown sender, blocklists, sender and receiver
scopes, expired grants, rate limit) must look the same to the caller. The
specific cause stays in the server log.
"""

import json
import logging
import time

import jwt as pyjwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from qwed_a2a.interceptor import TRUST_REJECTION_REASON, A2AVerificationInterceptor
from qwed_a2a.protocol import endpoints as ep
from qwed_a2a.protocol.schema import AgentMessage, PayloadType, VerdictStatus
from qwed_a2a.security.trust_boundary import TrustBoundary

SENDER = "agent-alpha"
RECEIVER = "agent-beta"
RATE_LIMIT = 2


def _boundary() -> TrustBoundary:
    return TrustBoundary(max_requests_per_minute=RATE_LIMIT, default_allow=False)


def _unknown_sender(tb):
    tb.trust_agent(RECEIVER)


def _blocked_sender(tb):
    tb.trust_agent(SENDER)
    tb.block_agent(SENDER)


def _blocked_receiver(tb):
    tb.trust_agent(SENDER)
    tb.block_agent(RECEIVER)


def _blocked_pair(tb):
    tb.trust_agent(SENDER)
    tb.block_pair(SENDER, RECEIVER)


def _sender_receiver_scope(tb):
    tb.trust_agent(SENDER, allowed_receivers=["someone-else"])


def _sender_type_scope(tb):
    tb.trust_agent(SENDER, allowed_payload_types=["code_execution"])


def _receiver_scope(tb):
    tb.trust_agent(SENDER)
    tb.trust_agent(RECEIVER, allowed_receivers=["someone-else"])


def _receiver_type_scope(tb):
    tb.trust_agent(SENDER)
    tb.trust_agent(RECEIVER, allowed_payload_types=["code_execution"])


def _expired_sender(tb):
    tb.trust_agent(SENDER, valid_until=time.time() - 60)


def _saturated(tb):
    tb.trust_agent(SENDER)
    for _ in range(RATE_LIMIT):
        assert tb.evaluate(SENDER, RECEIVER, payload_type="general")[0]


REJECTION_STATES = {
    "unknown_sender": _unknown_sender,
    "blocked_sender": _blocked_sender,
    "blocked_receiver": _blocked_receiver,
    "blocked_pair": _blocked_pair,
    "sender_receiver_scope": _sender_receiver_scope,
    "sender_type_scope": _sender_type_scope,
    "receiver_scope": _receiver_scope,
    "receiver_type_scope": _receiver_type_scope,
    "expired_sender": _expired_sender,
    "saturated": _saturated,
}

# Words from the detailed reasons that must never reach the caller.
LEAKY_WORDS = ("allowlist", "scope", "rate", "minute", "globally", "pair", "->")


def _message(sender=SENDER, receiver=RECEIVER) -> AgentMessage:
    return AgentMessage(
        sender_agent_id=sender,
        receiver_agent_id=receiver,
        payload_type=PayloadType.GENERAL,
        payload={"msg": "hello"},
    )


def _interceptor(crypto_service, tb) -> A2AVerificationInterceptor:
    return A2AVerificationInterceptor(crypto_service=crypto_service, trust_boundary=tb)


PER_REQUEST_FIELDS = ("audit_trace_id", "attestation_jwt", "verified_at")
PER_REQUEST_CLAIMS = frozenset({"jti", "iat", "exp"})
QWED_CLAIMS = frozenset(
    {"version", "verdict", "engine", "sender", "receiver", "deployment_id", "session_id"}
)


def _caller_view(data: dict) -> dict:
    """The verdict fields that do not vary per request."""
    return {k: v for k, v in data.items() if k not in PER_REQUEST_FIELDS}


@pytest.mark.asyncio
class TestUniformRejection:
    @pytest.mark.parametrize("state", list(REJECTION_STATES))
    async def test_every_state_returns_the_generic_reason(self, crypto_service, state):
        tb = _boundary()
        REJECTION_STATES[state](tb)
        verdict = await _interceptor(crypto_service, tb).intercept(
            _message(), trace_id=f"t_{state}"
        )
        assert verdict.status == VerdictStatus.BLOCKED
        assert verdict.engine_used == "trust_boundary"
        assert verdict.reason == TRUST_REJECTION_REASON
        assert verdict.details is None

    async def test_states_are_indistinguishable(self, crypto_service):
        views = []
        for state, setup in REJECTION_STATES.items():
            tb = _boundary()
            setup(tb)
            verdict = await _interceptor(crypto_service, tb).intercept(
                _message(), trace_id=f"t_{state}"
            )
            views.append(_caller_view(verdict.model_dump(mode="json")))
        assert all(view == views[0] for view in views)

    async def test_attestation_claims_do_not_carry_the_cause(self, crypto_service):
        """Every claim except the per-request ones (jti, iat, exp) must be
        equal across states, so no claim can carry the specific cause."""
        stable = []
        for state, setup in REJECTION_STATES.items():
            tb = _boundary()
            setup(tb)
            verdict = await _interceptor(crypto_service, tb).intercept(
                _message(), trace_id=f"t_{state}"
            )
            claims = pyjwt.decode(
                verdict.attestation_jwt, options={"verify_signature": False}
            )
            assert set(claims) == PER_REQUEST_CLAIMS | {"iss", "sub", "qwed_a2a"}
            assert set(claims["qwed_a2a"]) == QWED_CLAIMS
            assert claims["qwed_a2a"]["verdict"] == "blocked"
            assert claims["qwed_a2a"]["engine"] == "trust_boundary"
            stable.append(
                {k: v for k, v in claims.items() if k not in PER_REQUEST_CLAIMS}
            )
        assert all(claims == stable[0] for claims in stable)

    @pytest.mark.parametrize("word", LEAKY_WORDS)
    async def test_reason_has_no_detail(self, word):
        assert word not in TRUST_REJECTION_REASON.lower()

    @pytest.mark.parametrize(
        "sender",
        [
            "Agent-Alpha",  # case change
            "AGENT-ALPHA",
            "agent_alpha",  # separator swap
            "agentalpha",  # glued
            "agent-alphas",  # inflection
            "agent\u00a0alpha",  # no-break space
            "agent alpha",
            "\u0430gent-alpha",  # Cyrillic a
            "agent-\u03b1lpha",  # Greek alpha
            "agent-alpha\u200b",  # zero-width space
            "\uff41gent-alpha",  # fullwidth a (NFKC folds to "a")
            "a",  # short: _redact masks fully
            "abcd",
            "abcde",
            "x" * 255,
            "x" * 256,  # max length
        ],
    )
    async def test_look_alike_senders_get_the_same_answer(self, crypto_service, sender):
        """Near-misses of a trusted ID are rejected with the generic reason,
        so the answer gives no hint of how close the guess was."""
        tb = _boundary()
        tb.trust_agent(SENDER)
        tb.trust_agent(RECEIVER)
        verdict = await _interceptor(crypto_service, tb).intercept(
            _message(sender=sender), trace_id="t_lookalike"
        )
        assert verdict.status == VerdictStatus.BLOCKED
        assert verdict.reason == TRUST_REJECTION_REASON

    @pytest.mark.parametrize("sender", ["agent-alpha ", " agent-alpha", "  agent-alpha  "])
    async def test_padded_sender_is_the_same_agent(self, crypto_service, sender):
        """AgentMessage strips surrounding whitespace, so a padded ID is the
        trusted agent itself, not a near-miss."""
        tb = _boundary()
        tb.trust_agent(SENDER)
        verdict = await _interceptor(crypto_service, tb).intercept(
            _message(sender=sender), trace_id="t_padded"
        )
        assert verdict.status == VerdictStatus.UNVERIFIABLE


@pytest.mark.asyncio
class TestCauseIsLogged:
    @pytest.mark.parametrize(
        ("state", "logged"),
        [
            ("unknown_sender", "not in the trust allowlist"),
            ("blocked_sender", "is globally blocked"),
            ("blocked_pair", "is blocked"),
            ("sender_receiver_scope", "trust scope does not allow"),
            ("receiver_scope", "trust scope rejects"),
            ("saturated", f"{RATE_LIMIT}/minute"),
        ],
    )
    async def test_specific_reason_in_server_log(
        self, crypto_service, caplog, state, logged
    ):
        tb = _boundary()
        REJECTION_STATES[state](tb)
        with caplog.at_level(logging.WARNING):
            await _interceptor(crypto_service, tb).intercept(
                _message(), trace_id=f"t_log_{state}"
            )
        records = [r.getMessage() for r in caplog.records]
        assert any(f"t_log_{state}" in m and logged in m for m in records), records

    async def test_log_keeps_ids_redacted(self, crypto_service, caplog):
        tb = _boundary()
        with caplog.at_level(logging.WARNING):
            await _interceptor(crypto_service, tb).intercept(
                _message(sender="secret-sender-id"), trace_id="t_log_redact"
            )
        assert not any("secret-sender-id" in r.getMessage() for r in caplog.records)


class TestHttpProbeMatrix:
    """A low-privilege authenticated caller probing /a2a/intercept."""

    @pytest.fixture
    def client(self, monkeypatch):
        monkeypatch.delenv("QWED_A2A_TRUSTED_AGENTS", raising=False)
        monkeypatch.setenv("QWED_A2A_API_KEYS", json.dumps({"key-alpha": SENDER}))
        app = FastAPI()
        app.include_router(ep.router)
        return TestClient(app)

    def _probe(self, client, receiver, payload_type="general", sender=SENDER):
        resp = client.post(
            "/a2a/intercept",
            json={
                "sender_agent_id": sender,
                "receiver_agent_id": receiver,
                "payload_type": payload_type,
                "payload": {"msg": "hello"},
            },
            headers={"x-api-key": "key-alpha"},
        )
        assert resp.status_code == 200
        return _caller_view(resp.json())

    @pytest.mark.parametrize("state", list(REJECTION_STATES))
    def test_each_state_over_http(self, client, state):
        tb = _boundary()
        REJECTION_STATES[state](tb)
        ep.get_interceptor().trust = tb
        body = self._probe(client, RECEIVER)
        assert body["status"] == "blocked"
        assert body["engine_used"] == "trust_boundary"
        assert body["reason"] == TRUST_REJECTION_REASON

    def test_http_states_are_indistinguishable(self, client):
        bodies = []
        for setup in REJECTION_STATES.values():
            tb = _boundary()
            setup(tb)
            ep.get_interceptor().trust = tb
            bodies.append(self._probe(client, RECEIVER))
        assert all(body == bodies[0] for body in bodies)

    def test_spoofed_body_sender_gets_the_same_answer(self, client):
        """The body sender is overridden by the key; naming another agent
        in the body changes nothing the caller can see."""
        tb = _boundary()
        tb.trust_agent("treasury-agent")
        ep.get_interceptor().trust = tb
        own = self._probe(client, RECEIVER)
        spoofed = self._probe(client, RECEIVER, sender="treasury-agent")
        assert own == spoofed
        assert own["reason"] == TRUST_REJECTION_REASON
