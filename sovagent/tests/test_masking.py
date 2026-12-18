"""
Tests for reversible masking: transforms, restore, the vault and the API.
"""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sovagent.core.interceptor.app import create_app
from sovagent.core.interceptor.auth import Identity, hash_key
from sovagent.core.policy.policy_engine import PolicyContext, PolicyEngine, VerdictType
from sovagent.core.sanitizer import (
    MaskingSession,
    MaskingVault,
    RegexDetector,
    SessionNotFound,
)

DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"


def mask(session, text, types):
    return session.mask(text, RegexDetector().detect(text, list(types)), types)[0]


def engine_with(*rules):
    engine = PolicyEngine()
    assert engine.load_policy("p", {"name": "x", "rules": list(rules)})
    return engine


def rule(rule_id, types, transform=None):
    r = {"id": rule_id, "predicate": "contains_pii", "pii_types": types, "action": "sanitize"}
    if transform:
        r["transform"] = transform
    return r


# ----------------------------------------------------------------------
# Session: mask and restore
# ----------------------------------------------------------------------

def test_round_trip():
    s = MaskingSession()
    masked = mask(s, "Mail a@x.in and b@x.in, then a@x.in", ["EMAIL"])
    assert masked == "Mail [EMAIL_1] and [EMAIL_2], then [EMAIL_1]"
    assert s.restore(masked) == "Mail a@x.in and b@x.in, then a@x.in"


def test_restore_tolerates_model_rewrites_and_keeps_unknown():
    s = MaskingSession()
    mask(s, "a@x.in", ["EMAIL"])
    assert s.restore("[Email 1] [email_1] [ EMAIL-1 ]") == "a@x.in a@x.in a@x.in"
    assert s.restore("[EMAIL_9] EMAIL_1 [SSN_REDACTED]") == "[EMAIL_9] EMAIL_1 [SSN_REDACTED]"


def test_restore_nested_values():
    s = MaskingSession()
    mask(s, "a@x.in", ["EMAIL"])
    assert s.restore({"to": ["[EMAIL_1]"], "n": 3}) == {"to": ["a@x.in"], "n": 3}


def test_placeholder_typed_by_user_is_never_reused():
    s = MaskingSession()
    masked = mask(s, "Literal [EMAIL_1] and a@x.in", ["EMAIL"])
    assert masked == "Literal [EMAIL_1] and [EMAIL_2]"
    assert s.restore(masked) == "Literal [EMAIL_1] and a@x.in"


def test_redact_keeps_nothing():
    s = MaskingSession()
    text = "SSN 123-45-6789"
    masked, n = s.mask(text, RegexDetector().detect(text, ["SSN"]), {"SSN": "redact"})
    assert (masked, n) == ("SSN [SSN_REDACTED]", 1)
    assert s.mapping == {}


# ----------------------------------------------------------------------
# Engine and policy
# ----------------------------------------------------------------------

def test_redact_wins_over_mask():
    engine = engine_with(rule("m", ["SSN", "EMAIL"]), rule("r", ["SSN"], "redact"))
    v = engine.evaluate("123-45-6789 a@x.in", PolicyContext())
    assert v.sanitized_prompt == "[SSN_REDACTED] [EMAIL_1]"
    assert v.pseudonym_map == {"[EMAIL_1]": "a@x.in"}
    assert v.metadata["redactions"] == {"EMAIL": 1, "SSN": 1}


def test_default_policy_redacts_and_masks():
    engine = PolicyEngine()
    engine.load_policy_path(DEFAULT_POLICY)
    v = engine.evaluate("card 4532-1234-5678-9014 mail a@x.in", PolicyContext())
    assert v.sanitized_prompt == "card [CREDIT_CARD_REDACTED] mail [EMAIL_1]"


@pytest.mark.parametrize("bad", [
    {"transform": "shred"},
    {"action": "block", "transform": "mask"},
])
def test_bad_transform_rejected(bad):
    assert not PolicyEngine().load_policy("p", {"name": "x", "rules": [{**rule("r", ["SSN"]), **bad}]})


def test_session_keeps_numbering_across_calls_despite_cache():
    engine = engine_with(rule("m", ["EMAIL"]))
    ctx = PolicyContext()
    # Fill the cache with a session-less verdict for the same text.
    assert engine.evaluate("b@x.in", ctx).sanitized_prompt == "[EMAIL_1]"
    session = MaskingSession()
    assert engine.evaluate("a@x.in", ctx, masking_session=session).sanitized_prompt == "[EMAIL_1]"
    assert engine.evaluate("b@x.in", ctx, masking_session=session).sanitized_prompt == "[EMAIL_2]"
    # And the session's result must not leak into the shared cache.
    assert engine.evaluate("b@x.in", ctx).sanitized_prompt == "[EMAIL_1]"


def test_tool_args_share_one_session():
    engine = engine_with(rule("m", ["EMAIL"]))
    session = MaskingSession()
    v = engine.evaluate_tool_call(
        "send", {"note": "see [EMAIL_1]", "to": "a@x.in"}, PolicyContext(), session
    )
    assert v.verdict_type == VerdictType.SANITIZED
    assert v.sanitized_args == {"note": "see [EMAIL_1]", "to": "[EMAIL_2]"}


# ----------------------------------------------------------------------
# Vault
# ----------------------------------------------------------------------

def test_vault_is_per_owner():
    vault = MaskingVault()
    sid = vault.add("ana")
    assert vault.get(sid, "ana")
    with pytest.raises(SessionNotFound):
        vault.get(sid, "bob")
    with pytest.raises(SessionNotFound):
        vault.delete(sid, "bob")
    vault.delete(sid, "ana")
    with pytest.raises(SessionNotFound):
        vault.get(sid, "ana")


def test_vault_expires_after_idle_time():
    now = [0.0]
    vault = MaskingVault(ttl_seconds=10, clock=lambda: now[0])
    sid = vault.add("ana")
    now[0] = 9
    vault.get(sid, "ana")  # restarts the timer
    now[0] = 18
    vault.get(sid, "ana")
    now[0] = 29
    with pytest.raises(SessionNotFound):
        vault.get(sid, "ana")
    assert len(vault) == 0


def test_vault_drops_least_recently_used():
    vault = MaskingVault(max_sessions=2)
    a, b = vault.add("u"), vault.add("u")
    vault.get(a, "u")
    vault.add("u")
    vault.get(a, "u")
    with pytest.raises(SessionNotFound):
        vault.get(b, "u")


# ----------------------------------------------------------------------
# API
# ----------------------------------------------------------------------

KEYS = {
    hash_key("ana-key"): Identity(user_id="ana", role="admin"),
    hash_key("bob-key"): Identity(user_id="bob", role="admin"),
}
ANA = {"X-API-Key": "ana-key"}
BOB = {"X-API-Key": "bob-key"}


@pytest.fixture
def client():
    return TestClient(create_app(policy_path=str(DEFAULT_POLICY), api_keys=KEYS))


def test_api_mask_then_restore(client):
    first = client.post("/v1/intercept/prompt", headers=ANA, json={"prompt": "Mail a@x.in"}).json()
    assert first["prompt"] == "Mail [EMAIL_1]"
    sid = first["session_id"]

    second = client.post("/v1/route/prompt", headers=ANA,
                         json={"prompt": "Also b@x.in", "session_id": sid}).json()
    assert second["payload"]["prompt"] == "Also [EMAIL_2]"
    assert second["session_id"] == sid

    tool = client.post("/v1/intercept/tool", headers=ANA, json={
        "tool_name": "send_email", "args": {"to": "a@x.in"}, "session_id": sid}).json()
    assert tool["args"] == {"to": "[EMAIL_1]"}

    restored = client.post("/v1/rehydrate", headers=ANA,
                           json={"session_id": sid, "content": "Dear [EMAIL_1] / [EMAIL_2]"}).json()
    assert restored == {"content": "Dear a@x.in / b@x.in"}


def test_api_no_session_when_nothing_to_restore(client):
    for prompt in ("hello", "SSN 123-45-6789"):
        body = client.post("/v1/intercept/prompt", headers=ANA, json={"prompt": prompt}).json()
        assert "session_id" not in body


def test_api_sessions_are_private_and_deletable(client):
    sid = client.post("/v1/intercept/prompt", headers=ANA, json={"prompt": "a@x.in"}).json()["session_id"]
    ask = {"session_id": sid, "content": "[EMAIL_1]"}
    assert client.post("/v1/rehydrate", headers=BOB, json=ask).status_code == 404
    assert client.post("/v1/intercept/prompt", headers=BOB,
                       json={"prompt": "x", "session_id": sid}).status_code == 404
    assert client.post("/v1/rehydrate", json=ask).status_code == 401
    assert client.delete(f"/v1/sessions/{sid}", headers=BOB).status_code == 404
    assert client.delete(f"/v1/sessions/{sid}", headers=ANA).status_code == 204
    assert client.post("/v1/rehydrate", headers=ANA, json=ask).status_code == 404
