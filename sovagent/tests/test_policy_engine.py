"""
Tests for the real PolicyEngine (no mocks).

These cover the behaviour the interceptor tests can't see because they mock
the engine: tool-argument checks, real sanitization, local fallback, and
strictest-action-wins.
"""

import pytest

from sovagent.core.policy.policy_engine import (
    PolicyContext,
    PolicyEngine,
    VerdictType,
)


def make_engine(*rules, name="test"):
    engine = PolicyEngine()
    assert engine.load_policy("p", {"name": name, "rules": list(rules)})
    return engine


SANITIZE_SSN = {"id": "ssn", "predicate": "contains_pii", "pii_types": ["SSN"], "action": "sanitize"}
BLOCK_CARD = {"id": "card", "predicate": "contains_pii", "pii_types": ["CREDIT_CARD"], "action": "block"}
LOCAL_RESTRICTED = {"id": "restricted", "predicate": "classification_above", "min_classification": "INTERNAL"}


class TestLoading:
    def test_rejects_missing_name(self):
        assert PolicyEngine().load_policy("p", {"rules": []}) is False

    def test_rejects_unknown_predicate(self):
        engine = PolicyEngine()
        assert engine.load_policy("p", {"name": "x", "rules": [{"id": "r", "predicate": "nope"}]}) is False

    def test_rejects_sanitize_on_non_pii_rule(self):
        rule = {"id": "r", "predicate": "classification_above", "action": "sanitize"}
        assert PolicyEngine().load_policy("p", {"name": "x", "rules": [rule]}) is False

    def test_rejects_pii_rule_without_types(self):
        rule = {"id": "r", "predicate": "contains_pii"}
        assert PolicyEngine().load_policy("p", {"name": "x", "rules": [rule]}) is False

    def test_rejects_unknown_field(self):
        rule = {"id": "r", "predicate": "role_not_allowed", "forbidden_roles": ["x"], "typo": 1}
        assert PolicyEngine().load_policy("p", {"name": "x", "rules": [rule]}) is False

    def test_classification_rule_defaults_to_local_fallback(self):
        engine = make_engine(LOCAL_RESTRICTED)
        assert engine._policies["p"]["rules"][0]["action"] == "local_fallback"

    def test_classification_rule_legacy_flag_false_blocks(self):
        engine = make_engine({**LOCAL_RESTRICTED, "fallback_to_local": False})
        verdict = engine.evaluate("x", PolicyContext(data_classification="RESTRICTED"))
        assert verdict.verdict_type == VerdictType.BLOCKED

    def test_loading_clears_cache(self):
        engine = PolicyEngine()
        ctx = PolicyContext()
        assert engine.evaluate("SSN 123-45-6789", ctx).allowed
        engine.load_policy("p", {"name": "x", "rules": [BLOCK_CARD | {"pii_types": ["SSN"]}]})
        assert not engine.evaluate("SSN 123-45-6789", ctx).allowed


class TestPrompts:
    def test_no_match_permits(self):
        verdict = make_engine(SANITIZE_SSN).evaluate("hello", PolicyContext())
        assert verdict.allowed and verdict.verdict_type == VerdictType.PERMITTED

    def test_sanitize_masks_and_permits(self):
        verdict = make_engine(SANITIZE_SSN).evaluate(
            "SSN 123-45-6789 and again 123-45-6789, also 987-65-4321", PolicyContext()
        )
        assert verdict.allowed
        assert verdict.verdict_type == VerdictType.SANITIZED
        assert verdict.sanitized_prompt == "SSN [SSN_1] and again [SSN_1], also [SSN_2]"
        assert verdict.metadata["redactions"] == {"SSN": 2}

    def test_sanitize_only_masks_listed_types(self):
        verdict = make_engine(SANITIZE_SSN).evaluate(
            "SSN 123-45-6789 mail a@b.com", PolicyContext()
        )
        assert verdict.sanitized_prompt == "SSN [SSN_1] mail a@b.com"

    def test_credit_card_masked_as_card_not_ssn(self):
        rule = {**SANITIZE_SSN, "pii_types": ["SSN", "CREDIT_CARD"]}
        verdict = make_engine(rule).evaluate("card 4532-1234-5678-9012", PolicyContext())
        assert verdict.sanitized_prompt == "card [CREDIT_CARD_1]"

    def test_classification_routes_local(self):
        verdict = make_engine(LOCAL_RESTRICTED).evaluate(
            "quarterly numbers", PolicyContext(data_classification="RESTRICTED")
        )
        assert verdict.allowed
        assert verdict.requires_local_fallback
        assert verdict.verdict_type == VerdictType.REPLAN

    def test_classification_at_threshold_permits(self):
        verdict = make_engine(LOCAL_RESTRICTED).evaluate(
            "x", PolicyContext(data_classification="INTERNAL")
        )
        assert verdict.verdict_type == VerdictType.PERMITTED

    def test_block_beats_sanitize(self):
        verdict = make_engine(SANITIZE_SSN, BLOCK_CARD).evaluate(
            "SSN 123-45-6789 card 4532-1234-5678-9012", PolicyContext()
        )
        assert not verdict.allowed
        assert verdict.policy_id == "p"
        assert set(verdict.metadata["rules_matched"]) == {"ssn", "card"}

    def test_local_beats_sanitize(self):
        verdict = make_engine(SANITIZE_SSN, LOCAL_RESTRICTED).evaluate(
            "SSN 123-45-6789", PolicyContext(data_classification="RESTRICTED")
        )
        assert verdict.verdict_type == VerdictType.REPLAN
        assert verdict.sanitized_prompt is None

    def test_role_scoped_rule(self):
        rule = {**BLOCK_CARD, "applicable_roles": ["intern"]}
        engine = make_engine(rule)
        text = "4532-1234-5678-9012"
        assert not engine.evaluate(text, PolicyContext(user_role="intern")).allowed
        assert engine.evaluate(text, PolicyContext(user_role="admin")).allowed

    def test_role_not_allowed(self):
        engine = make_engine({"id": "r", "predicate": "role_not_allowed", "forbidden_roles": ["guest"]})
        assert not engine.evaluate("x", PolicyContext(user_role="guest")).allowed
        assert engine.evaluate("x", PolicyContext(user_role="analyst")).allowed

    def test_applies_to_tool_call_only_skips_prompts(self):
        engine = make_engine({**BLOCK_CARD, "applies_to": ["tool_call"]})
        assert engine.evaluate("4532-1234-5678-9012", PolicyContext(), "prompt").allowed


class TestToolCalls:
    def test_pii_in_args_is_sanitized(self):
        engine = make_engine(SANITIZE_SSN)
        verdict = engine.evaluate_tool_call(
            "send_email",
            {"to": "hr", "body": "SSN 123-45-6789", "cc": ["note 123-45-6789"], "n": 3},
            PolicyContext(),
        )
        assert verdict.verdict_type == VerdictType.SANITIZED
        assert verdict.sanitized_args == {
            "to": "hr", "body": "SSN [SSN_1]", "cc": ["note [SSN_1]"], "n": 3
        }

    def test_pii_in_args_is_blocked(self):
        verdict = make_engine(BLOCK_CARD).evaluate_tool_call(
            "post", {"text": "4532 1234 5678 9012"}, PolicyContext()
        )
        assert not verdict.allowed

    def test_path_in_args_is_checked(self):
        engine = make_engine({"id": "secrets", "predicate": "path_restricted", "restricted_paths": ["/etc/*"]})
        assert not engine.evaluate_tool_call("read_file", {"path": "/etc/shadow"}, PolicyContext()).allowed
        assert not engine.evaluate_tool_call(
            "copy", {"files": [{"src_path": "/etc/passwd"}]}, PolicyContext()
        ).allowed
        assert engine.evaluate_tool_call("read_file", {"path": "/srv/report.pdf"}, PolicyContext()).allowed

    def test_resource_path_is_checked(self):
        engine = make_engine({"id": "secrets", "predicate": "path_restricted", "restricted_paths": ["*secret*"]})
        assert not engine.evaluate("x", PolicyContext(resource_path="/data/secret/keys")).allowed

    def test_tool_restricted(self):
        engine = make_engine({
            "id": "destructive", "predicate": "tool_restricted", "tools": ["delete_*"],
            "applicable_roles": ["analyst"],
        })
        ctx = PolicyContext(user_role="analyst")
        assert not engine.evaluate_tool_call("delete_database", {}, ctx).allowed
        assert engine.evaluate_tool_call("read_file", {}, ctx).allowed
        assert engine.evaluate_tool_call("delete_database", {}, PolicyContext(user_role="admin")).allowed

    def test_tool_restricted_ignores_prompts(self):
        engine = make_engine({"id": "d", "predicate": "tool_restricted", "tools": ["*"]})
        assert engine.evaluate("delete everything", PolicyContext()).allowed

    def test_sanitize_with_nothing_to_mask_in_args_blocks(self):
        # PII only in the tool name: matched, but no argument can be masked.
        verdict = make_engine(SANITIZE_SSN).evaluate_tool_call(
            "lookup-123-45-6789", {"q": "x"}, PolicyContext()
        )
        assert not verdict.allowed

    def test_args_are_part_of_cache_key(self):
        engine = make_engine(BLOCK_CARD)
        ctx = PolicyContext()
        assert engine.evaluate_tool_call("post", {"t": "hi"}, ctx).allowed
        assert not engine.evaluate_tool_call("post", {"t": "4532-1234-5678-9012"}, ctx).allowed

    def test_caller_context_not_mutated(self):
        ctx = PolicyContext(metadata={"k": "v"})
        make_engine(SANITIZE_SSN).evaluate_tool_call("t", {"a": 1}, ctx)
        assert ctx.metadata == {"k": "v"}


@pytest.mark.parametrize("value,pii_type", [
    ("4532-1234-5678-9012", "CREDIT_CARD"),
    ("123-45-6789", "SSN"),
    ("someone@example.org", "EMAIL"),
    ("(555) 123-4567", "PHONE"),
    ("10.0.0.12", "IP_ADDRESS"),
])
def test_each_pii_type_detected(value, pii_type):
    assert PolicyEngine()._detect_pii(f"value: {value}", [pii_type])
