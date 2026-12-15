"""
Tests for LLM Gateway interceptor.

Tests follow TDD pattern:
- RED: Tests that should fail initially
- GREEN: Implementation that passes tests
- REFACTOR: Cleanup and optimization
"""

import pytest
import pytest_asyncio
from unittest.mock import Mock, AsyncMock, patch
from fastapi.testclient import TestClient
from fastapi import FastAPI

from sovagent.core.interceptor.llm_gateway import LLMGateway, GatewayConfig
from sovagent.core.policy.policy_engine import PolicyEngine, PolicyVerdict


class TestLLMGateway:
    """Test suite for LLM Gateway interceptor."""

    @pytest.fixture
    def mock_policy_engine(self):
        """Create a mock policy engine for testing."""
        engine = Mock(spec=PolicyEngine)
        engine.evaluate = Mock(return_value=PolicyVerdict(allowed=True, reason=""))
        return engine

    @pytest.fixture
    def app(self, mock_policy_engine):
        """Create a FastAPI test app with LLM Gateway middleware."""
        app = FastAPI()
        config = GatewayConfig(enabled=True, timeout_ms=5000)
        gateway = LLMGateway(policy_engine=mock_policy_engine, config=config)

        @app.post("/v1/completions")
        async def completions_endpoint(request: dict):
            result = await gateway.intercept_prompt(
                prompt=request.get("prompt", ""),
                metadata=request.get("metadata", {})
            )
            return result

        return app

    @pytest.fixture
    def client(self, app):
        """Create a test client."""
        return TestClient(app)

    def test_gateway_permits_compliant_prompt(self, mock_policy_engine):
        """Test that compliant prompts are permitted through."""
        mock_policy_engine.evaluate.return_value = PolicyVerdict(
            allowed=True, reason="Compliant prompt"
        )
        config = GatewayConfig(enabled=True)
        gateway = LLMGateway(policy_engine=mock_policy_engine, config=config)

        import asyncio
        verdict, transformed = asyncio.run(gateway.intercept_prompt(
            prompt="Summarize the quarterly earnings report.",
            metadata={"user_id": "user_123", "context": "finance"}
        ))

        assert verdict == "permitted"
        assert transformed == "Summarize the quarterly earnings report."

    def test_gateway_blocks_non_compliant_prompt(self, mock_policy_engine):
        """Test that non-compliant prompts are blocked."""
        mock_policy_engine.evaluate.return_value = PolicyVerdict(
            allowed=False, reason="Prompt contains RESTRICTED data: credit_card_number"
        )
        config = GatewayConfig(enabled=True)
        gateway = LLMGateway(policy_engine=mock_policy_engine, config=config)

        import asyncio
        verdict, transformed = asyncio.run(gateway.intercept_prompt(
            prompt="My credit card number is 4532-1234-5678-9012.",
            metadata={"user_id": "user_123"}
        ))

        assert verdict == "blocked"
        assert "4532-1234-5678-9012" in transformed

    def test_gateway_returns_sanitized_prompt(self, mock_policy_engine):
        """Test that prompts are sanitized when configured."""
        mock_policy_engine.evaluate.return_value = PolicyVerdict(
            allowed=True,
            reason="Sanitization required",
            requires_sanitization=True,
            sanitized_prompt="Summarize the quarterly earnings report for [ENTITY_1]."
        )
        config = GatewayConfig(enabled=True)
        gateway = LLMGateway(policy_engine=mock_policy_engine, config=config)

        import asyncio
        verdict, transformed = asyncio.run(gateway.intercept_prompt(
            prompt="Summarize Apple's Q4 earnings.",
            metadata={"user_id": "user_123"}
        ))

        assert verdict == "sanitized"
        assert "[ENTITY_1]" in transformed

    def test_gateway_config_timeout(self, mock_policy_engine):
        """Test that gateway respects timeout configuration."""
        config = GatewayConfig(enabled=True, timeout_ms=100)
        gateway = LLMGateway(policy_engine=mock_policy_engine, config=config)

        assert gateway.config.timeout_ms == 100

    def test_gateway_disabled_mode(self, mock_policy_engine):
        """Test that disabled gateway permits all prompts."""
        config = GatewayConfig(enabled=False)
        gateway = LLMGateway(policy_engine=mock_policy_engine, config=config)

        import asyncio

        async def run_test():
            verdict, transformed = await gateway.intercept_prompt(
                prompt="Any prompt here",
                metadata={}
            )
            return verdict, transformed

        verdict, transformed = asyncio.run(run_test())
        assert verdict == "permitted"
        assert transformed == "Any prompt here"


class TestLLMGatewayAsync:
    """Test async operations of LLM Gateway."""

    @pytest.fixture
    def mock_engine(self):
        """Create mock policy engine for async tests."""
        engine = Mock(spec=PolicyEngine)
        # The implementation uses the sync evaluate() method wrapped in asyncio.to_thread
        engine.evaluate = Mock(return_value=PolicyVerdict(allowed=True, reason=""))
        return engine

    @pytest.mark.asyncio
    async def test_async_intercept_returns_tuple(self, mock_engine):
        """Test that async intercept returns (verdict, transformed_prompt) tuple."""
        config = GatewayConfig(enabled=True)
        gateway = LLMGateway(policy_engine=mock_engine, config=config)

        verdict, transformed = await gateway.intercept_prompt(
            prompt="Test prompt",
            metadata={"key": "value"}
        )

        assert isinstance(verdict, str)
        assert isinstance(transformed, str)
        mock_engine.evaluate.assert_called_once()

    @pytest.mark.asyncio
    async def test_async_intercept_with_sensitive_data(self, mock_engine):
        """Test interception of sensitive data triggers policy evaluation."""
        config = GatewayConfig(enabled=True)
        gateway = LLMGateway(policy_engine=mock_engine, config=config)

        sensitive_prompt = "SSN: 123-45-6789"

        verdict, transformed = await gateway.intercept_prompt(
            prompt=sensitive_prompt,
            metadata={"user_id": "user_456"}
        )

        # Verify policy engine was called with sensitive prompt
        mock_engine.evaluate.assert_called_once()


class TestGatewayConfig:
    """Tests for GatewayConfig validation."""

    def test_default_config(self):
        """Test default configuration values."""
        config = GatewayConfig()

        assert config.enabled is True
        assert config.timeout_ms == 30000  # 30 seconds default
        assert config.audit_enabled is True

    def test_custom_config(self):
        """Test custom configuration."""
        config = GatewayConfig(
            enabled=True,
            timeout_ms=5000,
            audit_enabled=False,
            cache_ttl_seconds=300
        )

        assert config.timeout_ms == 5000
        assert config.cache_ttl_seconds == 300

    def test_config_validation(self):
        """Test configuration validation."""
        with pytest.raises(ValueError):
            GatewayConfig(timeout_ms=0)  # timeout must be positive

        with pytest.raises(ValueError):
            GatewayConfig(timeout_ms=-100)  # timeout must be positive