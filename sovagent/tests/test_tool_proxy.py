"""
Tests for Tool Proxy interceptor.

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

from sovagent.core.interceptor.tool_proxy import ToolProxy, ToolProxyConfig
from sovagent.core.policy.policy_engine import PolicyVerdict


class TestToolProxy:
    """Test suite for Tool Proxy interceptor."""

    @pytest.fixture
    def mock_policy_engine(self):
        """Create a mock policy engine for testing."""
        engine = Mock()
        engine.evaluate = Mock(return_value=PolicyVerdict(allowed=True, reason=""))
        return engine

    @pytest.fixture
    def app(self, mock_policy_engine):
        """Create a FastAPI test app with Tool Proxy middleware."""
        app = FastAPI()
        config = ToolProxyConfig(enabled=True, timeout_ms=5000)
        proxy = ToolProxy(policy_engine=mock_policy_engine, config=config)

        @app.post("/mcp/tools/execute")
        async def execute_tool(request: dict):
            result = await proxy.intercept_tool_call(
                tool_name=request.get("tool_name", ""),
                args=request.get("args", {})
            )
            return result

        return app

    @pytest.fixture
    def client(self, app):
        """Create a test client."""
        return TestClient(app)

    def test_proxy_permits_compliant_tool_call(self, mock_policy_engine):
        """Test that compliant tool calls are permitted."""
        mock_policy_engine.evaluate.return_value = PolicyVerdict(
            allowed=True, reason="Tool call compliant"
        )
        config = ToolProxyConfig(enabled=True)
        proxy = ToolProxy(policy_engine=mock_policy_engine, config=config)

        import asyncio
        verdict, transformed = asyncio.run(proxy.intercept_tool_call(
            tool_name="read_file",
            args={"path": "/public/docs/report.pdf"}
        ))

        assert verdict == "permitted"
        assert transformed == {"path": "/public/docs/report.pdf"}

    def test_proxy_blocks_restricted_tool(self, mock_policy_engine):
        """Test that restricted tool calls are blocked."""
        mock_policy_engine.evaluate.return_value = PolicyVerdict(
            allowed=False,
            reason="Tool 'delete_database' is RESTRICTED for role: analyst"
        )
        config = ToolProxyConfig(enabled=True)
        proxy = ToolProxy(policy_engine=mock_policy_engine, config=config)

        import asyncio
        verdict, transformed = asyncio.run(proxy.intercept_tool_call(
            tool_name="delete_database",
            args={"table": "users", "cascade": True}
        ))

        assert verdict == "blocked"
        assert "delete_database" in mock_policy_engine.evaluate.call_args[0][0]

    def test_proxy_blocks_access_to_sensitive_paths(self, mock_policy_engine):
        """Test blocking access to sensitive file paths."""
        mock_policy_engine.evaluate.return_value = PolicyVerdict(
            allowed=False,
            reason="Path '/etc/secrets/passwords.json' is RESTRICTED"
        )
        config = ToolProxyConfig(enabled=True)
        proxy = ToolProxy(policy_engine=mock_policy_engine, config=config)

        import asyncio
        verdict, transformed = asyncio.run(proxy.intercept_tool_call(
            tool_name="read_file",
            args={"path": "/etc/secrets/passwords.json"}
        ))

        assert verdict == "blocked"

    def test_proxy_returns_sanitized_args(self, mock_policy_engine):
        """Test that tool args are sanitized when required."""
        mock_policy_engine.evaluate.return_value = PolicyVerdict(
            allowed=True,
            reason="Sanitization applied",
            requires_sanitization=True,
            sanitized_args={"user_id": "<REDACTED_USER_ID>"}
        )
        config = ToolProxyConfig(enabled=True)
        proxy = ToolProxy(policy_engine=mock_policy_engine, config=config)

        import asyncio
        verdict, transformed = asyncio.run(proxy.intercept_tool_call(
            tool_name="send_email",
            args={"to": "user@example.com", "user_id": "user_12345"}
        ))

        assert verdict == "sanitized"
        assert transformed["user_id"] == "<REDACTED_USER_ID>"

    def test_proxy_config_timeout(self, mock_policy_engine):
        """Test that proxy respects timeout configuration."""
        config = ToolProxyConfig(enabled=True, timeout_ms=1000)
        proxy = ToolProxy(policy_engine=mock_policy_engine, config=config)

        assert proxy.config.timeout_ms == 1000

    def test_proxy_disabled_mode(self, mock_policy_engine):
        """Test that disabled proxy permits all tool calls."""
        config = ToolProxyConfig(enabled=False)
        proxy = ToolProxy(policy_engine=mock_policy_engine, config=config)

        import asyncio

        async def run_test():
            verdict, transformed = await proxy.intercept_tool_call(
                tool_name="any_tool",
                args={"key": "value"}
            )
            return verdict, transformed

        verdict, transformed = asyncio.run(run_test())
        assert verdict == "permitted"
        assert transformed == {"key": "value"}


class TestToolProxyAsync:
    """Test async operations of Tool Proxy."""

    @pytest.fixture
    def mock_engine(self):
        """Create mock policy engine for async tests."""
        engine = Mock()
        # The implementation uses the sync evaluate() method wrapped in asyncio.to_thread
        engine.evaluate = Mock(return_value=PolicyVerdict(allowed=True, reason=""))
        return engine

    @pytest.mark.asyncio
    async def test_async_intercept_returns_tuple(self, mock_engine):
        """Test that async intercept returns (verdict, transformed_args) tuple."""
        config = ToolProxyConfig(enabled=True)
        proxy = ToolProxy(policy_engine=mock_engine, config=config)

        verdict, transformed = await proxy.intercept_tool_call(
            tool_name="read_file",
            args={"path": "/test/file.txt"}
        )

        assert isinstance(verdict, str)
        assert isinstance(transformed, dict)
        mock_engine.evaluate.assert_called_once()

    @pytest.mark.asyncio
    async def test_async_intercept_with_restricted_tool(self, mock_engine):
        """Test that restricted tools are properly evaluated."""
        config = ToolProxyConfig(enabled=True)
        proxy = ToolProxy(policy_engine=mock_engine, config=config)

        mock_engine.evaluate.return_value = PolicyVerdict(
            allowed=False,
            reason="Tool 'sudo' is not permitted"
        )

        verdict, transformed = await proxy.intercept_tool_call(
            tool_name="sudo",
            args={"command": "rm -rf /"}
        )

        assert verdict == "blocked"
        mock_engine.evaluate.assert_called_once()


class TestToolProxyConfig:
    """Tests for ToolProxyConfig validation."""

    def test_default_config(self):
        """Test default configuration values."""
        config = ToolProxyConfig()

        assert config.enabled is True
        assert config.timeout_ms == 30000  # 30 seconds default
        assert config.audit_enabled is True
        assert config.whitelisted_tools == []  # Empty means all allowed by default

    def test_custom_config(self):
        """Test custom configuration with tool whitelist."""
        config = ToolProxyConfig(
            enabled=True,
            timeout_ms=5000,
            audit_enabled=True,
            whitelisted_tools=["read_file", "write_file", "list_directory"]
        )

        assert config.whitelisted_tools == ["read_file", "write_file", "list_directory"]
        assert len(config.whitelisted_tools) == 3

    def test_config_validation(self):
        """Test configuration validation."""
        with pytest.raises(ValueError):
            ToolProxyConfig(timeout_ms=0)  # timeout must be positive

        with pytest.raises(ValueError):
            ToolProxyConfig(timeout_ms=-100)  # timeout must be positive


class TestToolProxyToolRegistry:
    """Tests for Tool Proxy tool registry functionality."""
    
    @pytest.fixture
    def mock_policy_engine(self):
        """Create a mock policy engine."""
        engine = Mock()
        engine.evaluate = Mock(return_value=PolicyVerdict(allowed=True, reason=""))
        return engine

    def test_register_tool(self, mock_policy_engine):
        """Test registering a new tool with its schema."""
        config = ToolProxyConfig(enabled=True)
        proxy = ToolProxy(policy_engine=mock_policy_engine, config=config)

        proxy.register_tool(
            name="send_email",
            schema={
                "type": "object",
                "properties": {
                    "to": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"}
                },
                "required": ["to", "subject"]
            }
        )

        assert "send_email" in proxy._tool_registry

    def test_get_tool_schema(self, mock_policy_engine):
        """Test retrieving a tool's schema."""
        config = ToolProxyConfig(enabled=True)
        proxy = ToolProxy(policy_engine=mock_policy_engine, config=config)

        proxy.register_tool(
            name="query_database",
            schema={"type": "object", "properties": {"query": {"type": "string"}}}
        )

        schema = proxy.get_tool_schema("query_database")
        assert schema is not None
        assert schema["properties"]["query"]["type"] == "string"

    def test_unknown_tool_returns_none_schema(self, mock_policy_engine):
        """Test that unknown tools return None schema."""
        config = ToolProxyConfig(enabled=True)
        proxy = ToolProxy(policy_engine=mock_policy_engine, config=config)

        schema = proxy.get_tool_schema("unknown_tool")
        assert schema is None