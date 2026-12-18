"""
Model executors: where an allowed prompt actually runs.

The runtime, not the agent, holds the cloud credentials, so an agent can't
reach a cloud model except through the policy checks.
"""

from sovagent.core.executor.base import ExecutorError, ModelExecutor
from sovagent.core.executor.groq import GroqExecutor
from sovagent.core.executor.ollama import OllamaExecutor

__all__ = ["ExecutorError", "ModelExecutor", "GroqExecutor", "OllamaExecutor"]
