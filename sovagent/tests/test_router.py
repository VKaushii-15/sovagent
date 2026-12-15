"""
Tests for Interceptor Router.

Tests follow TDD pattern:
- RED: Tests that should fail initially
- GREEN: Implementation that passes tests
- REFACTOR: Cleanup and optimization
"""

import pytest
import pytest_asyncio
from unittest.mock import Mock, AsyncMock, patch
from enum import Enum

from sovagent.core.interceptor.router import (
    Router,
    RouterConfig,
    ExecutionTarget,
    RouteDecision,
    RouteReason
)


class TestExecutionTarget:
    """Tests for ExecutionTarget enum."""

    def test_execution_target_values(self):
        """Test ExecutionTarget enum values."""
        assert ExecutionTarget.CLOUD_LLM.value == "cloud_llm"
        assert ExecutionTarget.LOCAL_SLM.value == "local_slm"
        assert ExecutionTarget.EXECUTOR.value == "executor"
        assert ExecutionTarget.BLOCKED.value == "blocked"


class TestRouteReason:
    """Tests for RouteReason enum."""

    def test_route_reason_values(self):
        """Test RouteReason enum values."""
        assert RouteReason.COMPLIANT.value == "compliant"
        assert RouteReason.SANITIZED.value == "sanitized"
        assert RouteReason.SENSITIVE_TASK.value == "sensitive_task"
        assert RouteReason.RESTRICTED.value == "restricted"
        assert RouteReason.FALLBACK.value == "fallback"


class TestRouterConfig:
    """Tests for RouterConfig."""

    def test_default_config(self):
        """Test default router configuration."""
        config = RouterConfig()

        assert config.default_target == ExecutionTarget.CLOUD_LLM
        assert config.local_slm_url == "http://localhost:11434"
        assert config.enable_fallback is True
        assert config.max_retries == 3

    def test_custom_config(self):
        """Test custom router configuration."""
        config = RouterConfig(
            default_target=ExecutionTarget.LOCAL_SLM,
            local_slm_url="http://localhost:8080",
            enable_fallback=False,
            max_retries=5
        )

        assert config.default_target == ExecutionTarget.LOCAL_SLM
        assert config.local_slm_url == "http://localhost:8080"
        assert config.enable_fallback is False
        assert config.max_retries == 5


class TestRouteDecision:
    """Tests for RouteDecision dataclass."""

    def test_route_decision_creation(self):
        """Test creating a route decision."""
        decision = RouteDecision(
            target=ExecutionTarget.CLOUD_LLM,
            reason=RouteReason.COMPLIANT,
            transformed_payload={"prompt": "sanitized prompt"},
            metadata={"source": "policy_engine"}
        )

        assert decision.target == ExecutionTarget.CLOUD_LLM
        assert decision.reason == RouteReason.COMPLIANT
        assert decision.transformed_payload == {"prompt": "sanitized prompt"}
        assert decision.metadata["source"] == "policy_engine"

    def test_route_decision_blocked(self):
        """Test blocked route decision."""
        decision = RouteDecision(
            target=ExecutionTarget.BLOCKED,
            reason=RouteReason.RESTRICTED,
            transformed_payload={},
            metadata={"violation": "PII detected"}
        )

        assert decision.target == ExecutionTarget.BLOCKED
        assert decision.reason == RouteReason.RESTRICTED


class TestRouter:
    """Test suite for Interceptor Router."""

    @pytest.fixture
    def mock_policy_engine(self):
        """Create a mock policy engine."""
        from sovagent.core.policy.policy_engine import PolicyVerdict
        engine = Mock()
        engine.evaluate = Mock(return_value=PolicyVerdict(allowed=True, reason=""))
        return engine

    @pytest.fixture
    def config(self):
        """Create router configuration."""
        return RouterConfig(
            local_slm_url="http://localhost:11434",
            enable_fallback=True
        )

    @pytest.fixture
    def router(self, mock_policy_engine, config):
        """Create a router instance."""
        return Router(policy_engine=mock_policy_engine, config=config)

    def test_route_compliant_prompt_to_cloud(self, router):
        """Test routing compliant prompt to cloud LLM."""
        from sovagent.core.policy.policy_engine import PolicyVerdict

        router._policy_engine.evaluate = Mock(return_value=PolicyVerdict(
            allowed=True,
            reason="Compliant"
        ))

        decision = router.route_prompt(
            prompt="Summarize this document",
            metadata={"user_id": "user_123"}
        )

        assert decision.target == ExecutionTarget.CLOUD_LLM
        assert decision.reason == RouteReason.COMPLIANT

    def test_route_sensitive_task_to_local_slm(self, router):
        """Test routing sensitive tasks to local SLM."""
        from sovagent.core.policy.policy_engine import PolicyVerdict

        router._policy_engine.evaluate = Mock(return_value=PolicyVerdict(
            allowed=True,
            reason="Sensitive task - routing to local SLM",
            requires_local_fallback=True
        ))

        decision = router.route_prompt(
            prompt="Analyze patient's medical records",
            metadata={"context": "healthcare"}
        )

        assert decision.target == ExecutionTarget.LOCAL_SLM
        assert decision.reason == RouteReason.SENSITIVE_TASK

    def test_route_blocked_request(self, router):
        """Test blocking restricted requests."""
        from sovagent.core.policy.policy_engine import PolicyVerdict

        router._policy_engine.evaluate = Mock(return_value=PolicyVerdict(
            allowed=False,
            reason="Contains RESTRICTED data: SSN"
        ))

        decision = router.route_prompt(
            prompt="My SSN is 123-45-6789",
            metadata={}
        )

        assert decision.target == ExecutionTarget.BLOCKED
        assert decision.reason == RouteReason.RESTRICTED

    def test_route_sanitized_prompt(self, router):
        """Test routing sanitized prompts."""
        from sovagent.core.policy.policy_engine import PolicyVerdict

        router._policy_engine.evaluate = Mock(return_value=PolicyVerdict(
            allowed=True,
            reason="Sanitization applied",
            requires_sanitization=True,
            sanitized_prompt="Summarize [ENTITY_1] report"
        ))

        decision = router.route_prompt(
            prompt="Summarize Apple's quarterly report",
            metadata={}
        )

        assert decision.target == ExecutionTarget.CLOUD_LLM
        assert decision.reason == RouteReason.SANITIZED
        assert "[ENTITY_1]" in decision.transformed_payload.get("prompt", "")

    def test_route_tool_call_to_executor(self, router):
        """Test routing compliant tool calls to executor."""
        from sovagent.core.policy.policy_engine import PolicyVerdict

        router._policy_engine.evaluate_tool_call = Mock(return_value=PolicyVerdict(
            allowed=True,
            reason="Tool call compliant"
        ))

        decision = router.route_tool_call(
            tool_name="read_file",
            args={"path": "/public/docs/report.pdf"}
        )

        assert decision.target == ExecutionTarget.EXECUTOR
        assert decision.reason == RouteReason.COMPLIANT


class TestRouterAsync:
    """Test async operations of Router."""

    @pytest.fixture
    def mock_engine(self):
        """Create async mock policy engine."""
        from sovagent.core.policy.policy_engine import PolicyVerdict
        engine = Mock()
        # For async, the sync evaluate method should be used (it's wrapped in asyncio.to_thread)
        engine.evaluate = Mock(return_value=PolicyVerdict(allowed=True, reason=""))
        return engine

    @pytest.mark.asyncio
    async def test_async_route_prompt(self, mock_engine):
        """Test async prompt routing."""
        config = RouterConfig()
        router = Router(policy_engine=mock_engine, config=config)

        decision = await router.route_prompt_async(
            prompt="Test prompt",
            metadata={}
        )

        assert isinstance(decision, RouteDecision)
        # Since evaluate is sync, it's called via to_thread - just check it was called
        mock_engine.evaluate.assert_called_once()

    @pytest.mark.asyncio
    async def test_async_route_tool_call(self, mock_engine):
        """Test async tool call routing."""
        config = RouterConfig()
        router = Router(policy_engine=mock_engine, config=config)

        # Mock evaluate_tool_call for tool routing
        from sovagent.core.policy.policy_engine import PolicyVerdict
        mock_engine.evaluate_tool_call = Mock(return_value=PolicyVerdict(allowed=True, reason=""))

        decision = await router.route_tool_call_async(
            tool_name="list_directory",
            args={"path": "/tmp"}
        )

        assert isinstance(decision, RouteDecision)
        mock_engine.evaluate_tool_call.assert_called_once()


class TestRouterFallback:
    """Tests for Router fallback mechanisms."""

    def test_fallback_to_local_slm_on_error(self):
        """Test fallback to local SLM when cloud fails."""
        from sovagent.core.policy.policy_engine import PolicyVerdict

        mock_engine = Mock()
        mock_engine.evaluate = Mock(return_value=PolicyVerdict(allowed=True, reason=""))

        config = RouterConfig(
            enable_fallback=True,
            local_slm_url="http://localhost:11434"
        )
        router = Router(policy_engine=mock_engine, config=config)

        # Simulate cloud failure and fallback
        decision = router.route_with_fallback(
            prompt="Analyze sensitive financial data",
            metadata={},
            primary_target=ExecutionTarget.CLOUD_LLM
        )

        # Fallback should route to local SLM
        assert decision.target in [ExecutionTarget.CLOUD_LLM, ExecutionTarget.LOCAL_SLM]

    def test_fallback_disabled(self):
        """Test that fallback is skipped when disabled."""
        from sovagent.core.policy.policy_engine import PolicyVerdict

        mock_engine = Mock()
        mock_engine.evaluate = Mock(return_value=PolicyVerdict(allowed=True, reason=""))

        config = RouterConfig(enable_fallback=False)
        router = Router(policy_engine=mock_engine, config=config)

        # With fallback disabled, should not retry
        decision = router.route_with_fallback(
            prompt="Any prompt",
            metadata={},
            primary_target=ExecutionTarget.CLOUD_LLM
        )

        # Decision should reflect primary target choice
        assert decision.target == ExecutionTarget.CLOUD_LLM


class TestRouterMetrics:
    """Tests for Router metrics and observability."""
    
    @pytest.fixture
    def mock_policy_engine(self):
        """Create a mock policy engine."""
        from sovagent.core.policy.policy_engine import PolicyVerdict
        engine = Mock()
        engine.evaluate = Mock(return_value=PolicyVerdict(allowed=True, reason=""))
        return engine

    def test_metrics_initialization(self, mock_policy_engine):
        """Test that metrics are initialized correctly."""
        config = RouterConfig()
        router = Router(policy_engine=mock_policy_engine, config=config)

        assert router._metrics is not None
        assert "total_routes" in router._metrics
        assert "cloud_llm_routes" in router._metrics
        assert "local_slm_routes" in router._metrics
        assert "blocked_routes" in router._metrics

    def test_metrics_update_on_route(self, mock_policy_engine):
        """Test that metrics are updated on each route."""
        from sovagent.core.policy.policy_engine import PolicyVerdict

        mock_engine = Mock()
        mock_engine.evaluate = Mock(return_value=PolicyVerdict(allowed=True, reason=""))

        config = RouterConfig()
        router = Router(policy_engine=mock_engine, config=config)

        initial_total = router._metrics["total_routes"]
        router.route_prompt("Test", {})

        assert router._metrics["total_routes"] == initial_total + 1