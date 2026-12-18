"""
Tests for OPA-backed policy evaluation.

The fake-OPA tests always run. The real-OPA tests start an OPA server and
are skipped unless an `opa` binary is on PATH or SOVAGENT_OPA_BIN points to
one. They check that OPA and the built-in evaluator give the same verdicts,
and that an OPA restart (lost policies) doesn't turn into "permit everything".
"""

import json
import os
import shutil
import socket
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest

from sovagent.core.policy.policy_engine import (
    OPA_DATA_ROOT,
    OPA_MODULE_ID,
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
SSN_MATCH = {
    "policy_id": "t", "rule_id": "ssn", "predicate": "contains_pii",
    "action": "sanitize", "pii_types": ["SSN"],
}


class FakeOpa:
    """
    Minimal stand-in for an OPA server. It stores pushed data and answers
    decisions with whatever `triggered` the test sets, plus the stored
    revision, the way the real Rego program does.
    """

    def __init__(self, module_loaded=True):
        self.data = None
        self.module_loaded = module_loaded
        self.triggered = []
        self.down = False
        self.reject_writes = False
        self.requests = []

    def restart(self, keep_module=True):
        self.data = None
        self.module_loaded = keep_module

    def handler(self, req):
        self.requests.append((req.method, req.url.path))
        if self.down:
            raise httpx.ConnectError("down")
        if req.method == "PUT":
            if self.reject_writes:
                return httpx.Response(500)
            if req.url.path == f"/v1/data/{OPA_DATA_ROOT}":
                self.data = json.loads(req.content)
            elif req.url.path == f"/v1/policies/{OPA_MODULE_ID}":
                self.module_loaded = True
            return httpx.Response(204)
        if not self.module_loaded:
            return httpx.Response(200, json={})
        revision = (self.data or {}).get("revision")
        return httpx.Response(200, json={"result": {"revision": revision, "triggered": self.triggered}})

    def engine(self):
        return PolicyEngine(opa_url="http://opa:8181/", http_client=httpx.Client(
            transport=httpx.MockTransport(self.handler)))

    def count(self, method, path):
        return self.requests.count((method, path))


DATA_PATH = f"/v1/data/{OPA_DATA_ROOT}"
MODULE_PATH = f"/v1/policies/{OPA_MODULE_ID}"


class TestFakeOpa:
    def test_load_pushes_policies_and_revision(self):
        opa = FakeOpa()
        engine = opa.engine()
        assert engine.load_policy("t", POLICY)
        assert set(opa.data) == {"policies", "revision"}
        assert opa.data["policies"]["t"]["name"] == "t"
        assert opa.data["revision"] == engine._state_revision()

    def test_load_fails_if_opa_rejects(self):
        opa = FakeOpa()
        opa.reject_writes = True
        engine = opa.engine()
        assert engine.load_policy("t", POLICY) is False
        assert engine.list_policies() == []

    def test_matches_become_sanitized_verdict(self):
        opa = FakeOpa()
        engine = opa.engine()
        assert engine.load_policy("t", POLICY)
        opa.triggered = [SSN_MATCH]
        v = engine.evaluate("SSN 123-45-6789", PolicyContext())
        assert v.verdict_type == VerdictType.SANITIZED
        assert v.sanitized_prompt == "SSN [SSN_1]"

    def test_restart_triggers_resync_instead_of_permitting(self):
        opa = FakeOpa()
        engine = opa.engine()
        assert engine.load_policy("t", POLICY)
        opa.triggered = [SSN_MATCH]
        opa.restart()  # data lost; the old answer would be "no rules match"
        v = engine.evaluate("SSN 123-45-6789", PolicyContext())
        assert v.verdict_type == VerdictType.SANITIZED
        assert opa.count("PUT", DATA_PATH) == 2  # load + resync
        assert opa.count("PUT", MODULE_PATH) == 0

    def test_missing_module_is_uploaded(self):
        opa = FakeOpa(module_loaded=False)
        engine = opa.engine()
        assert engine.load_policy("t", POLICY)
        assert engine.evaluate("hello", PolicyContext()).allowed
        assert opa.count("PUT", MODULE_PATH) == 1

    def test_still_stale_after_resync_blocks(self):
        opa = FakeOpa()
        engine = opa.engine()
        assert engine.load_policy("t", POLICY)
        opa.handler_orig = opa.handler

        def always_stale(req):
            if req.method == "POST":
                return httpx.Response(200, json={"result": {"revision": "old", "triggered": []}})
            return opa.handler_orig(req)

        engine._http = httpx.Client(transport=httpx.MockTransport(always_stale))
        v = engine.evaluate("hello", PolicyContext())
        assert not v.allowed

    def test_unreachable_opa_fails_closed(self):
        opa = FakeOpa()
        opa.down = True
        v = opa.engine().evaluate("hello", PolicyContext())
        assert not v.allowed
        assert "unavailable" in v.reason

    def test_failures_are_not_cached(self):
        opa = FakeOpa()
        engine = opa.engine()
        opa.down = True
        assert not engine.evaluate("hello", PolicyContext()).allowed
        opa.down = False
        assert engine.evaluate("hello", PolicyContext()).allowed

    def test_reload_changes_revision(self):
        opa = FakeOpa()
        engine = opa.engine()
        engine.load_policy("t", POLICY)
        first = opa.data["revision"]
        engine.load_policy("u", {**POLICY, "name": "u"})
        assert opa.data["revision"] != first
        assert set(opa.data["policies"]) == {"t", "u"}


# ----------------------------------------------------------------------
# Real OPA
# ----------------------------------------------------------------------

def _opa_binary():
    return os.environ.get("SOVAGENT_OPA_BIN") or shutil.which("opa")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def _run_opa(with_rego=True):
    binary = _opa_binary()
    if not binary:
        pytest.skip("opa binary not found (set SOVAGENT_OPA_BIN or put opa on PATH)")
    port = _free_port()
    cmd = [binary, "run", "--server", "--addr", f"127.0.0.1:{port}"]
    if with_rego:
        cmd.append(str(REGO))
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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


@pytest.fixture(scope="module")
def opa_url():
    with _run_opa(with_rego=True) as url:
        yield url


PARITY_CASES = [
    ("prompt", "hello world", {}),
    ("prompt", "Email jane@corp.com, SSN 123-45-6789", {}),
    ("prompt", "card 4532 1234 5678 9014 from 10.1.2.3", {}),
    ("prompt", "quarterly plan", {"data_classification": "RESTRICTED"}),
    ("prompt", "quarterly plan", {"data_classification": "INTERNAL"}),
    ("prompt", "SSN 123-45-6789", {"data_classification": "CONFIDENTIAL"}),
    ("tool", ("read_file", {"path": "/etc/shadow"}), {}),
    ("tool", ("read_file", {"path": "/srv/app/config.env"}), {}),
    ("tool", ("read_file", {"path": "/srv/report.pdf"}), {}),
    ("tool", ("read_file", {"path": "/srv/../ETC/Shadow"}), {}),
    ("tool", ("read_file", {"path": "..\\..\\etc\\passwd"}), {}),
    ("tool", ("read_file", {"path": "C:\\App\\SECRET\\k.txt"}), {}),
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


def test_opa_receives_detection_results_not_raw_text(opa_url):
    sent = []

    class Spy(httpx.Client):
        def post(self, url, **kw):
            sent.append(kw.get("json"))
            return super().post(url, **kw)

    engine = PolicyEngine(opa_url=opa_url, http_client=Spy(timeout=5))
    assert engine.load_policy("t", POLICY)
    v = engine.evaluate("SSN 123-45-6789", PolicyContext())
    assert v.verdict_type == VerdictType.SANITIZED
    assert sent[-1]["input"]["detected_types"] == ["SSN"]
    assert "123-45-6789" not in json.dumps(sent[-1])  # raw text never sent to OPA


def test_real_opa_lost_data_is_resynced_not_permitted(opa_url):
    engine = PolicyEngine(opa_url=opa_url)
    assert engine.load_policy_path(DEFAULT_POLICY) == ["default"]
    # Simulate an OPA restart: its copy of the policies disappears.
    assert httpx.delete(f"{opa_url}/v1/data/{OPA_DATA_ROOT}").status_code == 204
    v = engine.evaluate_tool_call("read_file", {"path": "/etc/shadow"}, PolicyContext())
    assert v.verdict_type == VerdictType.BLOCKED
    assert v.metadata.get("error") is None, v.metadata  # blocked by the rule, after resync
    assert "secret-paths" in v.metadata["rules_matched"]


def test_real_opa_without_rego_gets_it_uploaded():
    with _run_opa(with_rego=False) as url:
        engine = PolicyEngine(opa_url=url)
        assert engine.load_policy_path(DEFAULT_POLICY) == ["default"]
        v = engine.evaluate("SSN 123-45-6789", PolicyContext())
        assert v.verdict_type == VerdictType.SANITIZED
        assert v.sanitized_prompt == "SSN [SSN_REDACTED]"


TARGET_POLICY = {"name": "targets", "rules": [
    {"id": "mod", "predicate": "model_not_authorized", "allowed_models": ["openai/gpt-oss-*", "a/b-?"]},
    {"id": "res", "predicate": "out_of_jurisdiction", "allowed_regions": ["IN", "APAC"]},
]}


@pytest.mark.parametrize("model,region", [
    ("openai/gpt-oss-120b", "IN"), ("openai/gpt-oss-120b", "US"), ("qwen/qwen3", "apac"),
    ("qwen/qwen3", "US"), ("llama3.2", "LOCAL"), (None, None),
])
def test_opa_matches_builtin_for_target_rules(opa_url, model, region):
    local, remote = PolicyEngine(), PolicyEngine(opa_url=opa_url)
    assert local.load_policy("targets", TARGET_POLICY)
    assert remote.load_policy("targets", TARGET_POLICY)
    ctx = PolicyContext(target_model=model, target_region=region)
    a, b = local.evaluate("hi", ctx), remote.evaluate("hi", ctx)
    assert (a.verdict_type, sorted(a.metadata["rules_matched"])) == (
        b.verdict_type, sorted(b.metadata["rules_matched"]))
