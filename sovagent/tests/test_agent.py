"""
Tests for the tool gate, the agent loop and /v1/run. Models are scripted.
"""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sovagent.core.agent.demo_tools import SENT, demo_tools
from sovagent.core.agent.tools import check_tool_call
from sovagent.core.executor import ModelExecutor
from sovagent.core.interceptor.app import create_app
from sovagent.core.interceptor.auth import Identity, hash_key
from sovagent.core.policy.policy_engine import PolicyContext, PolicyEngine
from sovagent.core.replanner import Replanner

pytest.importorskip("langgraph")
from sovagent.core.agent.loop import Agent, parse_action  # noqa: E402

DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"


class Scripted(ModelExecutor):
    def __init__(self, region, replies):
        self.name, self.region = region.lower(), region
        self.model = "local-model" if region == "LOCAL" else "cloud-model"
        self.replies, self.seen = list(replies), []

    def generate(self, prompt):
        self.seen.append(prompt)
        return self.replies.pop(0)


def call(tool, **args):
    return json.dumps({"tool": tool, "args": args})


def final(text):
    return json.dumps({"final": text})


@pytest.fixture
def engine():
    e = PolicyEngine()
    e.load_policy_path(DEFAULT_POLICY)
    return e


@pytest.fixture(autouse=True)
def clear_outbox():
    SENT.clear()


def agent_with(engine, cloud=(), local=(), **kwargs):
    c, l = Scripted("US", cloud), Scripted("LOCAL", local)
    return Agent(Replanner(engine, l, c), demo_tools(), **kwargs), c, l


ADMIN = PolicyContext(user_role="admin")


# ----------------------------------------------------------------------
# Tool gate
# ----------------------------------------------------------------------

def test_external_tool_gets_masked_args(engine):
    d = check_tool_call(engine, "web_search", {"query": "who is a@x.in"}, ADMIN)
    assert (d.action, d.args) == ("run_masked", {"query": "who is [EMAIL_1]"})


def test_internal_tool_gets_real_args(engine):
    d = check_tool_call(engine, "lookup", {"name": "a@x.in"}, ADMIN, external=False)
    assert (d.action, d.args) == ("run", {"name": "a@x.in"})


def test_external_tool_refused_when_data_may_not_leave(engine):
    args = {"query": "our Q3 revenue of Rs 412 crore"}
    assert check_tool_call(engine, "web_search", args, ADMIN).action == "refuse"
    assert check_tool_call(engine, "read", args, ADMIN, external=False).action == "run"


def test_block_rules_apply_to_internal_tools(engine):
    d = check_tool_call(engine, "read_file", {"path": "/etc/shadow"}, ADMIN, external=False)
    assert d.action == "refuse"


# ----------------------------------------------------------------------
# Agent loop
# ----------------------------------------------------------------------

def test_parse_action():
    assert parse_action('sure: {"tool": "x", "args": {}} ok') == {"tool": "x", "args": {}}
    assert parse_action('{"a": 1} {"final": "y"}') == {"final": "y"}
    assert parse_action("just text {") == {"final": "just text {"}


def test_tool_then_answer(engine):
    agent, cloud, _ = agent_with(engine, cloud=[call("read_file", path="notes.txt"), final("10 am Friday")])
    r = agent.run("When is stand-up?", ADMIN)
    assert (r.status, r.answer) == ("completed", "10 am Friday")
    assert "Stand-up moved" in cloud.seen[1]


def test_confidential_tool_output_moves_the_task_local(engine):
    agent, cloud, local = agent_with(
        engine,
        cloud=[call("lookup_employee", name="asha")],
        local=[final("Asha is a team lead")],
    )
    r = agent.run("Who is Asha?", ADMIN)
    assert r.answer == "Asha is a team lead"
    assert "asha.rao@example.com" in local.seen[0]
    assert len(cloud.seen) == 1
    assert [s.get("target") or s.get("action") for s in r.trace] == ["cloud", "run", "local"]


def test_cloud_sees_placeholder_but_tool_gets_masked_value(engine):
    agent, cloud, _ = agent_with(
        engine, cloud=[call("send_email", to="bo@x.in", body="hi"), final("Sent to [EMAIL_1]")]
    )
    r = agent.run("Email bo@x.in and say hi", ADMIN)
    assert "bo@x.in" not in "".join(cloud.seen)
    assert SENT == [{"to": "[EMAIL_1]", "body": "hi"}]  # external mail service: masked
    assert r.answer == "Sent to bo@x.in"


def test_refused_call_is_reported_and_agent_replans(engine):
    agent, cloud, local = agent_with(
        engine,
        local=[call("web_search", query="our revenue of Rs 412 crore"), final("Kept it private")],
    )
    r = agent.run("Research our Q3 revenue of Rs 412 crore.", ADMIN)
    assert (r.status, r.answer) == ("completed", "Kept it private")
    assert "was refused by policy" in local.seen[1]
    assert not cloud.seen


def test_bad_tool_call_and_step_limit(engine):
    agent, _, _ = agent_with(engine, cloud=[call("nope")] * 5, max_steps=2)
    r = agent.run("do it", ADMIN)
    assert r.status == "incomplete"
    assert all(s["tool"] == "unknown" for s in r.trace if s["kind"] == "tool")


def test_failing_tool_does_not_crash(engine):
    agent, cloud, _ = agent_with(engine, cloud=[call("read_file", wrong=1), final("ok")])
    assert agent.run("read", ADMIN).status == "completed"
    assert "read_file failed (TypeError)" in cloud.seen[1]


def test_blocked_task(engine):
    agent, cloud, local = agent_with(engine)
    r = agent.run("x", PolicyContext(resource_path="/etc/shadow"))
    assert (r.status, r.answer) == ("blocked", None)
    assert not cloud.seen and not local.seen


def test_trace_holds_no_values(engine):
    agent, _, _ = agent_with(engine, cloud=[call("send_email", to="bo@x.in", body="hi"), final("done")])
    assert "bo@x.in" not in json.dumps(agent.run("Email bo@x.in", ADMIN).trace)


# ----------------------------------------------------------------------
# /v1/run
# ----------------------------------------------------------------------

KEYS = {hash_key("k"): Identity(user_id="ana", role="admin")}


def test_run_endpoint():
    app = create_app(
        policy_path=str(DEFAULT_POLICY), api_keys=KEYS, tools=demo_tools(),
        cloud_executor=Scripted("US", [final("Hello [EMAIL_1]")]),
        local_executor=Scripted("LOCAL", []),
    )
    client = TestClient(app)
    assert client.post("/v1/run", json={"task": "x"}).status_code == 401
    body = client.post("/v1/run", headers={"X-API-Key": "k"}, json={"task": "Greet a@x.in"}).json()
    assert (body["status"], body["answer"]) == ("completed", "Hello a@x.in")
    assert body["session_id"]
