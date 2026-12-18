"""
Tests for YAML policy loading and the shipped default policy.
"""

from pathlib import Path

import pytest

from sovagent.core.policy.loader import PolicyLoadError, load_policies, load_policy_file
from sovagent.core.policy.policy_engine import PolicyContext, PolicyEngine, VerdictType

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = REPO_ROOT / "policies" / "default.yaml"


def test_default_policy_is_valid():
    policy = load_policy_file(DEFAULT_POLICY)
    assert policy.name == "default"
    assert {r.id for r in policy.rules} >= {"pii-sanitize", "restricted-data-local"}


def test_load_directory(tmp_path):
    (tmp_path / "a.yaml").write_text("name: a\nrules: []\n")
    (tmp_path / "b.yml").write_text("name: b\nrules: []\n")
    (tmp_path / "notes.txt").write_text("ignored")
    assert sorted(load_policies(tmp_path)) == ["a", "b"]


def test_invalid_yaml_raises(tmp_path):
    f = tmp_path / "bad.yaml"
    f.write_text("name: [unclosed\n")
    with pytest.raises(PolicyLoadError):
        load_policy_file(f)


def test_schema_error_names_the_file(tmp_path):
    f = tmp_path / "bad.yaml"
    f.write_text("name: x\nrules:\n  - id: r\n    predicate: contains_pii\n")
    with pytest.raises(PolicyLoadError, match="bad.yaml"):
        load_policy_file(f)


def test_missing_path_raises(tmp_path):
    with pytest.raises(PolicyLoadError):
        load_policies(tmp_path / "nope")


class TestDefaultPolicyBehaviour:
    @pytest.fixture
    def engine(self):
        engine = PolicyEngine()
        assert engine.load_policy_path(DEFAULT_POLICY) == ["default"]
        return engine

    def test_pii_prompt_sanitized(self, engine):
        v = engine.evaluate("Email jane@corp.com about SSN 123-45-6789", PolicyContext())
        assert v.verdict_type == VerdictType.SANITIZED
        assert v.sanitized_prompt == "Email [EMAIL_1] about SSN [SSN_REDACTED]"

    def test_restricted_goes_local(self, engine):
        v = engine.evaluate("x", PolicyContext(data_classification="RESTRICTED"))
        assert v.verdict_type == VerdictType.REPLAN

    def test_secret_path_blocked(self, engine):
        v = engine.evaluate_tool_call("read_file", {"path": "/app/.env"}, PolicyContext())
        assert v.verdict_type == VerdictType.BLOCKED

    def test_analyst_cannot_delete(self, engine):
        v = engine.evaluate_tool_call("delete_table", {"t": "users"}, PolicyContext(user_role="analyst"))
        assert v.verdict_type == VerdictType.BLOCKED
