"""
Tests for OPA-backed policy evaluation.

The fake-transport tests always run. The parity test starts a real OPA server
and checks that OPA and the built-in evaluator give the same verdicts; it is
skipped unless an `opa` binary is on PATH or SOVAGENT_OPA_BIN points to one.
"""

import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from sovagent.core.policy.policy_engine import (
    OPA_DATA_ROOT,
    PII_PATTERNS,
    PolicyContext,
    PolicyEngine,
    VerdictType,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
REGO = REPO_ROOT / "sovagent" / "core" / "policy" / "rego" / "sovagent.rego"
DEFAULT_POLICY = REPO_ROOT / "policies" / "default.yaml"

POLICY = {
    "name": "t",
    "rules": [{"id": "ssn", "predicate": "contains_pii", "pii_types": ["SSN"], "action": "sanitize"}],
}


def fake_opa(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


class TestFakeOpa:
    def test_policies_and_patterns_pushed_on_load(self):
        seen = []

        def handler(req):
            seen.append((req.method, req.url.path))
            return httpx.Response(204)

        engine = PolicyEngine(opa_url="http://opa:8181/", http_client=fake_opa(handler))
        assert engine.load_policy("t", POLICY)
        assert ("PUT", f"/v1/data/{OPA_DATA_ROOT}/pii_patterns") in seen
        assert ("PUT", f"/v1/data/{OPA_DATA_ROOT}/policies/t") in seen

    def test_load_fails_if_opa_rejects(self):
        engine = PolicyEngine(opa_url="http://opa", http_client=fake_opa(lambda r: httpx.Response(500)))
        assert engine.load_policy("t", POLICY) is False
        assert engine.list_policies() == []

    def test_opa_matches_become_sanitized_verdict(self):
        def handler(req):
            if req.method == "PUT":
                return httpx.Response(204)
            return httpx.Response(200, json={"result": [{
                "policy_id": "t", "rule_id": "ssn", "predicate": "contains_pii",
                "action": "sanitize", "pii_types": ["SSN"],
            }]})

        engine = PolicyEngine(opa_url="http://opa", http_client=fake_opa(handler))
        assert engine.load_policy("t", POLICY)
        v = engine.evaluate("SSN 123-45-6789", PolicyContext())
        assert v.verdict_type == VerdictType.SANITIZED
        assert v.sanitized_prompt == "SSN [SSN_1]"

    def test_unreachable_opa_fails_closed(self):
        def handler(req):
            raise httpx.ConnectError("down")

        engine = PolicyEngine(opa_url="http://opa", http_client=fake_opa(handler))
        v = engine.evaluate("hello", PolicyContext())
        assert not v.allowed
        assert "unavailable" in v.reason

    def test_missing_result_fails_closed(self):
        engine = PolicyEngine(opa_url="http://opa", http_client=fake_opa(lambda r: httpx.Response(200, json={})))
        assert not engine.evaluate("hello", PolicyContext()).allowed

    def test_failures_are_not_cached(self):
        state = {"up": False}

        def handler(req):
            if not state["up"]:
                raise httpx.ConnectError("down")
            if req.method == "PUT":
                return httpx.Response(204)
            return httpx.Response(200, json={"result": []})

        engine = PolicyEngine(opa_url="http://opa", http_client=fake_opa(handler))
        assert not engine.evaluate("hello", PolicyContext()).allowed
        state["up"] = True
        assert engine.evaluate("hello", PolicyContext()).allowed


def _opa_binary():
    return os.environ.get("SOVAGENT_OPA_BIN") or shutil.which("opa")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def opa_url():
    binary = _opa_binary()
    if not binary:
        pytest.skip("opa binary not found (set SOVAGENT_OPA_BIN or put opa on PATH)")
    port = _free_port()
    proc = subprocess.Popen(
        [binary, "run", "--server", "--addr", f"127.0.0.1:{port}", str(REGO)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{url}/health", timeout=0.5).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
        else:
            pytest.fail("OPA server did not start")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


PARITY_CASES = [
    ("prompt", "hello world", {}),
    ("prompt", "Email jane@corp.com, SSN 123-45-6789", {}),
    ("prompt", "card 4532 1234 5678 9012 from 10.1.2.3", {}),
    ("prompt", "quarterly plan", {"data_classification": "RESTRICTED"}),
    ("prompt", "quarterly plan", {"data_classification": "INTERNAL"}),
    ("prompt", "SSN 123-45-6789", {"data_classification": "CONFIDENTIAL"}),
    ("tool", ("read_file", {"path": "/etc/shadow"}), {}),
    ("tool", ("read_file", {"path": "/srv/app/config.env"}), {}),
    ("tool", ("read_file", {"path": "/srv/report.pdf"}), {}),
    ("tool", ("send_email", {"to": "hr", "body": "SSN 123-45-6789"}), {}),
    ("tool", ("delete_table", {"t": "users"}), {"user_role": "analyst"}),
    ("tool", ("delete_table", {"t": "users"}), {"user_role": "admin"}),
    ("tool", ("summarise", {"doc": "x"}), {"data_classification": "RESTRICTED"}),
]


@pytest.mark.parametrize("kind,payload,ctx", PARITY_CASES)
def test_opa_matches_builtin_evaluator(opa_url, kind, payload, ctx):
    local = PolicyEngine()
    remote = PolicyEngine(opa_url=opa_url)
    assert local.load_policy_path(DEFAULT_POLICY) == ["default"]
    assert remote.load_policy_path(DEFAULT_POLICY) == ["default"]

    context = PolicyContext(**ctx)
    if kind == "prompt":
        a, b = local.evaluate(payload, context), remote.evaluate(payload, context)
    else:
        a, b = local.evaluate_tool_call(*payload, context), remote.evaluate_tool_call(*payload, context)

    assert b.metadata.get("error") is None, b.metadata
    assert a.verdict_type == b.verdict_type
    assert sorted(a.metadata["rules_matched"]) == sorted(b.metadata["rules_matched"])
    assert a.sanitized_prompt == b.sanitized_prompt
    assert a.sanitized_args == b.sanitized_args


def test_opa_uses_same_pii_patterns(opa_url):
    engine = PolicyEngine(opa_url=opa_url)
    assert engine.load_policy("t", POLICY)
    stored = httpx.get(f"{opa_url}/v1/data/{OPA_DATA_ROOT}/pii_patterns").json()["result"]
    assert stored == PII_PATTERNS
