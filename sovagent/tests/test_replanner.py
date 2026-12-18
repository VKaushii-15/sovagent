"""
Tests for the executors, the re-planner and the model/jurisdiction rules.
"""

import json
from pathlib import Path

import httpx
import pytest

from sovagent.core.executor import ExecutorError, GroqExecutor, ModelExecutor, OllamaExecutor
from sovagent.core.policy.policy_engine import PolicyContext, PolicyEngine, VerdictType
from sovagent.core.replanner import Replanner, split_tasks

DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"


class Fake(ModelExecutor):
    def __init__(self, name, region, model="m", fail=False, ready=True, echo=True):
        self.name, self.region, self.model = name, region, model
        self.fail, self.ready = fail, ready
        self.seen = []

    def available(self):
        return self.ready

    def generate(self, prompt):
        self.seen.append(prompt)
        if self.fail:
            raise ExecutorError("down")
        return f"{self.name}: {prompt}"


@pytest.fixture
def engine():
    e = PolicyEngine()
    e.load_policy_path(DEFAULT_POLICY)
    return e


def planner(engine, **cloud_kwargs):
    local = Fake("local", "LOCAL", "llama3.2")
    cloud = Fake("cloud", "US", "openai/gpt-oss-120b", **cloud_kwargs)
    return Replanner(engine, local, cloud), local, cloud


ADMIN = PolicyContext(user_role="admin")


# ----------------------------------------------------------------------
# The strategy ladder
# ----------------------------------------------------------------------

def test_safe_prompt_goes_to_cloud(engine):
    p, local, cloud = planner(engine)
    r = p.run("What is a Merkle tree?", ADMIN)
    assert (r.status, r.strategy) == ("completed", "cloud")
    assert not local.seen


def test_pii_is_masked_for_cloud_and_restored(engine):
    p, local, cloud = planner(engine)
    r = p.run("Mail asha@bank.in, SSN 123-45-6789", ADMIN)
    assert r.strategy == "mask"
    assert cloud.seen == ["Mail [EMAIL_1], SSN [SSN_REDACTED]"]
    assert r.answer == "cloud: Mail asha@bank.in, SSN [SSN_REDACTED]"


def test_financial_data_stays_local_unmasked(engine):
    p, local, cloud = planner(engine)
    r = p.run("Q3 revenue was Rs 412 crore.", ADMIN)
    assert r.strategy == "local"
    assert local.seen == ["Q3 revenue was Rs 412 crore."]
    assert cloud.seen == []


def test_classified_data_stays_local(engine):
    p, _, cloud = planner(engine)
    r = p.run("1. Say hi\n2. Say bye", PolicyContext(data_classification="RESTRICTED"))
    assert r.strategy == "local"
    assert cloud.seen == []


def test_split_keeps_only_sensitive_tasks_local(engine):
    p, local, cloud = planner(engine)
    r = p.run(
        "Please help with these:\n1. Explain what EBITDA means.\n"
        "2. Comment on our Q3 revenue of Rs 412 crore.\n3. Draft a mail to a@x.in.",
        ADMIN,
    )
    assert (r.status, r.strategy) == ("completed", "split")
    assert [s.target for s in r.steps] == ["cloud", "local", "cloud"]
    assert not any("412" in s for s in cloud.seen)
    assert not any("a@x.in" in s for s in cloud.seen)
    assert "a@x.in" in r.answer and r.answer.startswith("1. ")


def test_sensitive_intro_keeps_every_task_local(engine):
    p, _, cloud = planner(engine)
    r = p.run("Our Q3 revenue was Rs 412 crore.\n1. Summarise.\n2. Translate to Hindi.", ADMIN)
    assert r.strategy == "local"
    assert cloud.seen == []


def test_blocked_rule_is_final(engine):
    p, local, cloud = planner(engine)
    r = p.run("x", PolicyContext(resource_path="/etc/shadow"))
    assert (r.status, r.answer) == ("blocked", None)
    assert not local.seen and not cloud.seen


@pytest.mark.parametrize("cloud_kwargs", [{"fail": True}, {"ready": False}])
def test_cloud_unavailable_falls_back_to_local(engine, cloud_kwargs):
    p, local, _ = planner(engine, **cloud_kwargs)
    r = p.run("hello", ADMIN)
    assert (r.status, r.strategy) == ("completed", "local")
    assert local.seen == ["hello"]


def test_local_failure_blocks_and_never_uses_cloud(engine):
    p, local, cloud = planner(engine)
    local.fail = True
    r = p.run("Q3 revenue was Rs 412 crore.", ADMIN)
    assert r.status == "blocked"
    assert cloud.seen == []


def test_local_executor_must_be_local(engine):
    with pytest.raises(ValueError):
        Replanner(engine, Fake("cloud", "US"))


def test_steps_hold_no_real_values(engine):
    p, _, _ = planner(engine)
    r = p.run("Mail asha@bank.in", ADMIN)
    assert "asha" not in json.dumps([vars(s) for s in r.steps])


@pytest.mark.parametrize("prompt", [
    "Just one question",
    "1. Only one task",
    "1. Summarise the report.\n2. Translate the summary above.",
    "- a\n- b",
])
def test_lists_that_are_not_split(prompt):
    assert split_tasks(prompt) is None


def test_split_tasks_keeps_intro_and_continuations():
    assert split_tasks("Intro\n1) one\n  more\n2) two") == ("Intro", ["one\n  more", "two"])


# ----------------------------------------------------------------------
# Model and jurisdiction rules
# ----------------------------------------------------------------------

def rules_engine(*rules):
    e = PolicyEngine()
    assert e.load_policy("p", {"name": "x", "rules": list(rules)})
    return e


RESIDENCY = {"id": "res", "predicate": "out_of_jurisdiction", "allowed_regions": ["in"]}
MODELS = {"id": "mod", "predicate": "model_not_authorized", "allowed_models": ["openai/gpt-oss-*"]}


@pytest.mark.parametrize("rule,model,region,expected", [
    (RESIDENCY, "m", "US", VerdictType.REPLAN),
    (RESIDENCY, "m", "IN", VerdictType.PERMITTED),
    (RESIDENCY, "m", "LOCAL", VerdictType.PERMITTED),
    (RESIDENCY, None, None, VerdictType.PERMITTED),
    (MODELS, "qwen/qwen3.8-27b", "US", VerdictType.REPLAN),
    (MODELS, "OpenAI/GPT-OSS-120b", "US", VerdictType.PERMITTED),
    (MODELS, "llama3.2", "LOCAL", VerdictType.PERMITTED),
])
def test_target_rules(rule, model, region, expected):
    ctx = PolicyContext(target_model=model, target_region=region)
    assert rules_engine(rule).evaluate("hi", ctx).verdict_type == expected


def test_target_is_part_of_cache_key():
    e = rules_engine(RESIDENCY)
    assert e.evaluate("hi", PolicyContext(target_region="IN")).allowed
    assert e.evaluate("hi", PolicyContext(target_region="US")).requires_local_fallback


def test_out_of_jurisdiction_runs_locally():
    p, local, cloud = planner(rules_engine(RESIDENCY))
    assert p.run("hi", ADMIN).strategy == "local"
    assert cloud.seen == []


# ----------------------------------------------------------------------
# Executors
# ----------------------------------------------------------------------

def client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_ollama_request_and_answer():
    def handler(req):
        assert str(req.url) == "http://localhost:11434/api/chat"
        assert json.loads(req.content)["model"] == "llama3.2"
        return httpx.Response(200, json={"message": {"content": "ok"}})

    assert OllamaExecutor(model="llama3.2", url="http://localhost:11434",
                          http_client=client(handler)).generate("hi") == "ok"


def test_groq_request_and_answer():
    def handler(req):
        assert req.headers["authorization"] == "Bearer secret-key"
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    groq = GroqExecutor(api_key="secret-key", http_client=client(handler))
    assert groq.generate("hi") == "ok"


@pytest.mark.parametrize("response", [
    httpx.Response(401, json={"error": "secret-key is bad"}),
    httpx.Response(200, json={"nope": 1}),
    httpx.Response(200, json={"choices": [{"message": {"content": ""}}]}),
])
def test_groq_errors_do_not_leak_the_key(response):
    groq = GroqExecutor(api_key="secret-key", http_client=client(lambda req: response))
    with pytest.raises(ExecutorError) as e:
        groq.generate("hi")
    assert "secret-key" not in str(e.value)


def test_groq_without_key_is_unavailable():
    groq = GroqExecutor(api_key="")
    assert not groq.available()
    with pytest.raises(ExecutorError):
        groq.generate("hi")
