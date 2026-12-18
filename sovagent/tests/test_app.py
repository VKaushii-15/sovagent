"""
Tests for the FastAPI server.
"""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sovagent.core.interceptor.app import create_app

DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"


@pytest.fixture
def client():
    return TestClient(create_app(policy_path=str(DEFAULT_POLICY)))


def test_health(client):
    body = client.get("/health").json()
    assert body["status"] == "ok"
    assert body["policies"] == ["default"]
    assert body["opa_url"] is None


def test_intercept_prompt_sanitizes(client):
    r = client.post("/v1/intercept/prompt", json={"prompt": "SSN 123-45-6789"})
    assert r.json() == {"verdict": "sanitized", "prompt": "SSN [SSN_1]"}


def test_intercept_tool_checks_args(client):
    r = client.post("/v1/intercept/tool", json={
        "tool_name": "send_email", "args": {"body": "card 4532-1234-5678-9012"}
    })
    assert r.json() == {"verdict": "sanitized", "args": {"body": "card [CREDIT_CARD_1]"}}


def test_intercept_tool_blocks_secret_path(client):
    r = client.post("/v1/intercept/tool", json={"tool_name": "read_file", "args": {"path": "/etc/shadow"}})
    assert r.json()["verdict"] == "blocked"


def test_route_prompt_restricted_local(client):
    r = client.post("/v1/route/prompt", json={
        "prompt": "x", "metadata": {"data_classification": "RESTRICTED"}
    })
    assert r.json()["target"] == "local_slm"


def test_route_prompt_cloud_down(client):
    r = client.post("/v1/route/prompt", json={"prompt": "hello", "cloud_available": False})
    assert (r.json()["target"], r.json()["reason"]) == ("local_slm", "fallback")


def test_route_tool(client):
    r = client.post("/v1/route/tool", json={
        "tool_name": "delete_table", "args": {}, "metadata": {"user_role": "analyst"}
    })
    assert r.json()["target"] == "blocked"


def test_metrics(client):
    client.post("/v1/intercept/prompt", json={"prompt": "hi"})
    m = client.get("/metrics").json()
    assert m["gateway"]["permitted"] == 1
    assert set(m) == {"gateway", "tool_proxy", "router"}


def test_bad_request_rejected(client):
    assert client.post("/v1/intercept/prompt", json={}).status_code == 422


def test_missing_policy_path_starts_with_no_policies(tmp_path):
    c = TestClient(create_app(policy_path=str(tmp_path / "none")))
    assert c.get("/health").json()["policies"] == []
