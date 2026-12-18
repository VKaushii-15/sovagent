"""
Tests for the FastAPI server, including API-key authentication.
"""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sovagent.core.interceptor.app import create_app
from sovagent.core.interceptor.auth import Identity, hash_key

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = REPO_ROOT / "policies" / "default.yaml"
EXAMPLE_KEYS = REPO_ROOT / "config" / "api_keys.example.yaml"

ANALYST_KEY = "test-analyst-key"
ADMIN_KEY = "test-admin-key"
HR_KEY = "test-hr-key"

KEYS = {
    hash_key(ANALYST_KEY): Identity(user_id="ana", role="analyst"),
    hash_key(ADMIN_KEY): Identity(user_id="root", role="admin"),
    hash_key(HR_KEY): Identity(user_id="hr", role="analyst", min_classification="CONFIDENTIAL"),
}


def auth(key):
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def client():
    return TestClient(create_app(policy_path=str(DEFAULT_POLICY), api_keys=KEYS))


@pytest.fixture
def dev_client():
    return TestClient(create_app(policy_path=str(DEFAULT_POLICY), api_keys={}, dev_mode=True))


class TestEndpoints:
    def test_health_needs_no_key(self, client):
        body = client.get("/health").json()
        assert body["status"] == "ok"
        assert body["auth"] == "api_key"
        assert body["policies"] == ["default"]
        assert body["opa_url"] is None

    def test_intercept_prompt_sanitizes(self, client):
        r = client.post("/v1/intercept/prompt", json={"prompt": "SSN 123-45-6789"}, headers=auth(ADMIN_KEY))
        assert r.json() == {"verdict": "sanitized", "prompt": "SSN [SSN_REDACTED]"}

    def test_intercept_tool_checks_args(self, client):
        r = client.post("/v1/intercept/tool", headers=auth(ADMIN_KEY), json={
            "tool_name": "send_email", "args": {"body": "card 4532-1234-5678-9014"}
        })
        assert r.json() == {"verdict": "sanitized", "args": {"body": "card [CREDIT_CARD_REDACTED]"}}

    def test_intercept_tool_blocks_secret_path(self, client):
        r = client.post("/v1/intercept/tool", headers=auth(ADMIN_KEY),
                        json={"tool_name": "read_file", "args": {"path": "/etc/shadow"}})
        assert r.json()["verdict"] == "blocked"

    def test_route_prompt_restricted_local(self, client):
        r = client.post("/v1/route/prompt", headers=auth(ADMIN_KEY), json={
            "prompt": "x", "metadata": {"data_classification": "RESTRICTED"}
        })
        assert r.json()["target"] == "local_slm"

    def test_route_prompt_cloud_down(self, client):
        r = client.post("/v1/route/prompt", headers=auth(ADMIN_KEY),
                        json={"prompt": "hello", "cloud_available": False})
        assert (r.json()["target"], r.json()["reason"]) == ("local_slm", "fallback")

    def test_route_tool(self, client):
        r = client.post("/v1/route/tool", headers=auth(ANALYST_KEY),
                        json={"tool_name": "delete_table", "args": {}})
        assert r.json()["target"] == "blocked"

    def test_metrics(self, client):
        client.post("/v1/intercept/prompt", json={"prompt": "hi"}, headers=auth(ADMIN_KEY))
        m = client.get("/metrics", headers=auth(ADMIN_KEY)).json()
        assert m["gateway"]["permitted"] == 1
        assert set(m) == {"gateway", "tool_proxy", "router", "policy_cache_entries"}

    def test_bad_request_rejected(self, client):
        assert client.post("/v1/intercept/prompt", json={}, headers=auth(ADMIN_KEY)).status_code == 422


class TestAuthentication:
    @pytest.mark.parametrize("path,body", [
        ("/v1/intercept/prompt", {"prompt": "hi"}),
        ("/v1/intercept/tool", {"tool_name": "t"}),
        ("/v1/route/prompt", {"prompt": "hi"}),
        ("/v1/route/tool", {"tool_name": "t"}),
    ])
    def test_missing_key_rejected(self, client, path, body):
        r = client.post(path, json=body)
        assert r.status_code == 401
        assert r.headers["www-authenticate"] == "Bearer"

    def test_metrics_needs_key(self, client):
        assert client.get("/metrics").status_code == 401

    def test_wrong_key_rejected(self, client):
        r = client.post("/v1/intercept/prompt", json={"prompt": "hi"}, headers=auth("nope"))
        assert r.status_code == 401

    def test_x_api_key_header_accepted(self, client):
        r = client.post("/v1/intercept/prompt", json={"prompt": "hi"}, headers={"X-API-Key": ADMIN_KEY})
        assert r.status_code == 200

    def test_role_in_body_is_ignored(self, client):
        # An analyst claiming to be admin is still treated as an analyst.
        r = client.post("/v1/intercept/tool", headers=auth(ANALYST_KEY), json={
            "tool_name": "delete_table", "args": {}, "metadata": {"user_role": "admin", "user_id": "root"}
        })
        assert r.json()["verdict"] == "blocked"

    def test_admin_key_may_delete(self, client):
        r = client.post("/v1/intercept/tool", headers=auth(ADMIN_KEY),
                        json={"tool_name": "delete_table", "args": {}})
        assert r.json()["verdict"] == "permitted"

    def test_min_classification_applies_when_omitted(self, client):
        r = client.post("/v1/intercept/prompt", json={"prompt": "hello"}, headers=auth(HR_KEY))
        assert r.json()["verdict"] == "replan"

    def test_min_classification_cannot_be_lowered(self, client):
        r = client.post("/v1/intercept/prompt", headers=auth(HR_KEY), json={
            "prompt": "hello", "metadata": {"data_classification": "PUBLIC"}
        })
        assert r.json()["verdict"] == "replan"

    def test_classification_can_be_raised(self, client):
        r = client.post("/v1/intercept/prompt", headers=auth(ANALYST_KEY), json={
            "prompt": "hello", "metadata": {"data_classification": "RESTRICTED"}
        })
        assert r.json()["verdict"] == "replan"

    def test_unknown_classification_rejected(self, client):
        r = client.post("/v1/intercept/prompt", headers=auth(ANALYST_KEY), json={
            "prompt": "hello", "metadata": {"data_classification": "TOP_SECRET"}
        })
        assert r.status_code == 422


class TestStartup:
    def test_no_keys_and_no_dev_mode_refuses_to_start(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SOVAGENT_DEV_MODE", raising=False)
        with pytest.raises(RuntimeError, match="API keys"):
            create_app(policy_path=str(DEFAULT_POLICY), api_keys_path=str(tmp_path / "none.yaml"))

    def test_dev_mode_env_var(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SOVAGENT_DEV_MODE", "1")
        app = create_app(policy_path=str(DEFAULT_POLICY), api_keys_path=str(tmp_path / "none.yaml"))
        assert TestClient(app).get("/health").json()["auth"] == "dev_mode"

    def test_dev_mode_trusts_body(self, dev_client):
        r = dev_client.post("/v1/intercept/tool", json={
            "tool_name": "delete_table", "args": {}, "metadata": {"user_role": "analyst"}
        })
        assert r.json()["verdict"] == "blocked"
        assert dev_client.post("/v1/intercept/prompt", json={"prompt": "hi"}).status_code == 200

    def test_dev_mode_still_validates_classification(self, dev_client):
        r = dev_client.post("/v1/intercept/prompt", json={
            "prompt": "hi", "metadata": {"data_classification": "TOP_SECRET"}
        })
        assert r.status_code == 422

    def test_example_keys_file_works(self):
        app = create_app(policy_path=str(DEFAULT_POLICY), api_keys_path=str(EXAMPLE_KEYS), dev_mode=False)
        c = TestClient(app)
        r = c.post("/v1/intercept/prompt", json={"prompt": "hello"},
                   headers=auth("sov_demo_hr_agent_key_do_not_use"))
        assert r.json()["verdict"] == "replan"

    def test_missing_policy_path_starts_with_no_policies(self, tmp_path):
        c = TestClient(create_app(policy_path=str(tmp_path / "none"), api_keys=KEYS))
        assert c.get("/health").json()["policies"] == []
