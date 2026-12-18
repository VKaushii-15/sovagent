"""
Tools the agent may call, and the policy gate every call goes through.

A tool is external (its arguments leave our machines) unless registered
otherwise:

- external: policy may allow the call, allow it with masked arguments, or
  refuse it because the data may not leave
- internal: gets the real values; only block rules stop it
"""

from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, List, Optional

from sovagent.core.policy.policy_engine import (
    LOCAL_REGION,
    PolicyContext,
    PolicyEngine,
    VerdictType,
)
from sovagent.core.sanitizer.pseudonymizer import MaskingSession


@dataclass
class Tool:
    """
    Attributes:
        func: Called with the arguments as keywords
        parameters: Argument name -> short description, shown to the model
        external: True if arguments leave our machines
        region: Where an external tool runs (for out_of_jurisdiction)
        output_classification: Classification of what it returns, if any;
            it raises the classification of the rest of the task
    """

    name: str
    description: str
    func: Callable[..., Any]
    parameters: Dict[str, str] = field(default_factory=dict)
    external: bool = True
    region: str = "US"
    output_classification: Optional[str] = None


@dataclass
class ToolDecision:
    action: str                       # "run", "run_masked" or "refuse"
    args: Optional[Dict[str, Any]]    # what the tool may receive
    reason: str
    rules_matched: List[str] = field(default_factory=list)


def check_tool_call(
    engine: PolicyEngine,
    name: str,
    args: Dict[str, Any],
    context: PolicyContext,
    external: bool = True,
    region: str = "US",
    session: Optional[MaskingSession] = None,
) -> ToolDecision:
    ctx = replace(
        context,
        resource_type="tool_call",
        target_model=None,
        target_region=region if external else LOCAL_REGION,
    )
    verdict = engine.evaluate_tool_call(name, args, ctx, masking_session=session)
    rules = list(verdict.metadata.get("rules_matched", []))

    if not verdict.allowed:
        return ToolDecision("refuse", None, verdict.reason, rules)
    if not external:
        return ToolDecision("run", args, verdict.reason, rules)
    if verdict.verdict_type == VerdictType.REPLAN:
        return ToolDecision("refuse", None, f"data may not leave the organisation: {verdict.reason}", rules)
    if verdict.verdict_type == VerdictType.SANITIZED:
        if verdict.sanitized_args is None:
            return ToolDecision("refuse", None, "sanitization required but not available", rules)
        return ToolDecision("run_masked", verdict.sanitized_args, verdict.reason, rules)
    return ToolDecision("run", args, verdict.reason, rules)
