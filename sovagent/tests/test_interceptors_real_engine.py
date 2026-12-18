"""
End-to-end tests of the gateway, tool proxy and router with a real engine.
"""

import asyncio
import time
from unittest.mock import Mock

import pytest

from sovagent.core.interceptor.llm_gateway import GatewayConfig, LLMGateway
from sovagent.core.interceptor.router import ExecutionTarget, RouteReason, Router, RouterConfig
from sovagent.core.interceptor.tool_proxy import ToolProxy, ToolProxyConfig
from sovagent.core.policy.policy_engine import PolicyEngine, PolicyVerdict

POLICY = {
    "name": "test",
    "rules": [
        {"id": "ssn", "predicate": "contains_pii", "pii_types": ["SSN"], "action": "sanitize"},
        {"id": "card", "predicate": "contains_pii", "pii_types": ["CREDIT_CARD"], "action": "block"},
        {"id": "restricted", "predicate": "classification_above", "min_classification": "INTERNAL"},
        {"id": "analyst-delete", "predicate": "tool_restricted", "tools": ["delete_*"],
         "applicable_roles": ["analyst"]},
    ],
}


@pytest.fixture
def engine():
    e = PolicyEngine()
    assert e.load_policy("test", POLICY)
    return e


def run(coro):
    return asyncio.run(coro)


class TestGateway:
    def test_permit(self, engine):
        assert run(LLMGateway(engine).intercept_prompt("hello")) == ("permitted", "hello")

    def test_sanitize(self, engine):
        assert run(LLMGateway(engine).intercept_prompt("SSN 123-45-6789")) == ("sanitized", "SSN [SSN_1]")

    def test_block(self, engine):
        verdict, _ = run(LLMGateway(engine).intercept_prompt("card 4532-1234-5678-9012"))
        assert verdict == "blocked"

    def test_replan(self, engine):
        gw = LLMGateway(engine)
        assert run(gw.intercept_prompt("hi", {"data_classification": "RESTRICTED"})) == ("replan", "hi")
        assert gw.get_metrics()["replan"] == 1

    def test_sanitize_without_text_blocks(self):
        mock = Mock()
        mock.evaluate = Mock(return_value=PolicyVerdict(allowed=True, reason="", requires_sanitization=True))
        verdict, _ = run(LLMGateway(mock).intercept_prompt("x"))
        assert verdict == "blocked"

    def test_timeout_latency_recorded_in_ms(self):
        slow = Mock()
        slow.evaluate = Mock(side_effect=lambda *a: time.sleep(0.3))
        gw = LLMGateway(slow, GatewayConfig(timeout_ms=100))
        assert run(gw.intercept_prompt("x"))[0] == "blocked"
        # ~100 ms, not ~0.1 (seconds)
        assert gw.get_metrics()["avg_latency_ms"] >= 50


class TestToolProxy:
    def test_ssn_in_args_sanitized(self, engine):
        verdict, args = run(ToolProxy(engine).intercept_tool_call(
            "send_email", {"to": "hr", "body": "SSN 123-45-6789"}
        ))
        assert verdict == "sanitized"
        assert args == {"to": "hr", "body": "SSN [SSN_1]"}

    def test_card_in_args_blocked(self, engine):
        verdict, _ = run(ToolProxy(engine).intercept_tool_call("post", {"t": "4532-1234-5678-9012"}))
        assert verdict == "blocked"

    def test_clean_args_permitted(self, engine):
        assert run(ToolProxy(engine).intercept_tool_call("post", {"t": "hi"})) == ("permitted", {"t": "hi"})

    def test_role_metadata_used(self, engine):
        proxy = ToolProxy(engine)
        assert run(proxy.intercept_tool_call("delete_x", {}, {"user_role": "analyst"}))[0] == "blocked"
        assert run(proxy.intercept_tool_call("delete_x", {}, {"user_role": "admin"}))[0] == "permitted"

    def test_classification_metadata_replans(self, engine):
        verdict, _ = run(ToolProxy(engine).intercept_tool_call(
            "summarise", {"doc": "x"}, {"data_classification": "RESTRICTED"}
        ))
        assert verdict == "replan"

    def test_whitelist_enforced(self, engine):
        proxy = ToolProxy(engine, ToolProxyConfig(whitelisted_tools=["read_file"]))
        assert run(proxy.intercept_tool_call("read_file", {}))[0] == "permitted"
        assert run(proxy.intercept_tool_call("send_email", {}))[0] == "blocked"

    def test_timeout_latency_recorded_in_ms(self):
        slow = Mock()
        slow.evaluate = Mock(side_effect=lambda *a: time.sleep(0.3))
        proxy = ToolProxy(slow, ToolProxyConfig(timeout_ms=100))
        assert run(proxy.intercept_tool_call("t", {}))[0] == "blocked"
        assert proxy.get_metrics()["avg_latency_ms"] >= 50


class TestRouter:
    def test_sanitized_prompt_to_cloud(self, engine):
        d = Router(engine).route_prompt("SSN 123-45-6789")
        assert (d.target, d.reason) == (ExecutionTarget.CLOUD_LLM, RouteReason.SANITIZED)
        assert d.transformed_payload["prompt"] == "SSN [SSN_1]"

    def test_restricted_prompt_to_local(self, engine):
        d = Router(engine).route_prompt("x", {"data_classification": "RESTRICTED"})
        assert (d.target, d.reason) == (ExecutionTarget.LOCAL_SLM, RouteReason.SENSITIVE_TASK)

    def test_restricted_with_pii_stays_local_unmasked(self, engine):
        d = Router(engine).route_prompt("SSN 123-45-6789", {"data_classification": "RESTRICTED"})
        assert d.target == ExecutionTarget.LOCAL_SLM
        assert d.transformed_payload["prompt"] == "SSN 123-45-6789"

    def test_sanitized_tool_call_to_executor(self, engine):
        d = Router(engine).route_tool_call("send_email", {"body": "SSN 123-45-6789"})
        assert (d.target, d.reason) == (ExecutionTarget.EXECUTOR, RouteReason.SANITIZED)
        assert d.transformed_payload["args"] == {"body": "SSN [SSN_1]"}

    def test_blocked_tool_call(self, engine):
        d = Router(engine).route_tool_call("delete_x", {}, {"user_role": "analyst"})
        assert d.target == ExecutionTarget.BLOCKED


class TestRouteWithFallback:
    def test_cloud_down_falls_back_to_local_with_original_prompt(self, engine):
        router = Router(engine)
        d = router.route_with_fallback("SSN 123-45-6789", {}, ExecutionTarget.CLOUD_LLM, cloud_available=False)
        assert (d.target, d.reason) == (ExecutionTarget.LOCAL_SLM, RouteReason.FALLBACK)
        assert d.transformed_payload["prompt"] == "SSN 123-45-6789"
        assert router.get_metrics()["local_slm_routes"] == 1
        assert router.get_metrics()["total_routes"] == 1

    def test_cloud_up_stays_on_cloud(self, engine):
        d = Router(engine).route_with_fallback("hi", {}, ExecutionTarget.CLOUD_LLM, cloud_available=True)
        assert d.target == ExecutionTarget.CLOUD_LLM

    def test_health_check_used_when_not_told(self, engine):
        router = Router(engine, RouterConfig(cloud_health_check=lambda: False))
        assert router.route_with_fallback("hi", {}, ExecutionTarget.CLOUD_LLM).reason == RouteReason.FALLBACK

    def test_failing_health_check_counts_as_down(self, engine):
        def boom():
            raise ConnectionError
        router = Router(engine, RouterConfig(cloud_health_check=boom))
        assert router.route_with_fallback("hi", {}, ExecutionTarget.CLOUD_LLM).target == ExecutionTarget.LOCAL_SLM

    def test_fallback_disabled_stays_on_cloud(self, engine):
        router = Router(engine, RouterConfig(enable_fallback=False))
        d = router.route_with_fallback("hi", {}, ExecutionTarget.CLOUD_LLM, cloud_available=False)
        assert d.target == ExecutionTarget.CLOUD_LLM

    def test_blocked_is_never_rescued_by_fallback(self, engine):
        d = Router(engine).route_with_fallback(
            "4532-1234-5678-9012", {}, ExecutionTarget.CLOUD_LLM, cloud_available=False
        )
        assert d.target == ExecutionTarget.BLOCKED

    def test_prefer_local(self, engine):
        d = Router(engine).route_with_fallback("hi", {}, ExecutionTarget.LOCAL_SLM)
        assert d.target == ExecutionTarget.LOCAL_SLM
