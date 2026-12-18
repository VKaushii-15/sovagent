"""
The agent loop (LangGraph): the model proposes, the runtime decides.

    model ──(tool proposal)──> tool gate ──> model ...
      └──(final answer)──> end

Every model call goes through the re-planner (cloud, masked cloud or local)
and every tool call through the policy gate. A refused call is reported back
to the model so it can find another way.
"""

import json
import logging
from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Optional, TypedDict

from langgraph.graph import END, START, StateGraph

from sovagent.core.agent.tools import Tool, check_tool_call
from sovagent.core.policy.policy_engine import PolicyContext
from sovagent.core.policy.schema import CLASSIFICATION_LEVELS
from sovagent.core.replanner.replanner import Replanner
from sovagent.core.sanitizer.pseudonymizer import MaskingSession

logger = logging.getLogger(__name__)

_INSTRUCTIONS = """You are an assistant that completes a task, using tools when needed.
Reply with exactly one JSON object and nothing else:
{"tool": "<name>", "args": {...}}  to use a tool, or
{"final": "<your answer>"}  when the task is done."""

_MAX_RESULT_CHARS = 2000


@dataclass
class AgentResult:
    status: str                  # "completed", "blocked" or "incomplete"
    answer: Optional[str]
    trace: List[Dict[str, Any]] = field(default_factory=list)  # no prompts or values


class _State(TypedDict):
    context: PolicyContext
    session: MaskingSession
    task: str
    history: List[str]
    trace: List[Dict[str, Any]]
    proposal: Optional[Dict[str, Any]]
    calls: int
    status: str
    answer: Optional[str]


def parse_action(text: str) -> Dict[str, Any]:
    """The first JSON object with "tool" or "final"; otherwise the text is the answer."""
    decoder = json.JSONDecoder()
    start = text.find("{")
    while start != -1:
        try:
            value, _ = decoder.raw_decode(text, start)
        except ValueError:
            value = None
        if isinstance(value, dict) and ("tool" in value or "final" in value):
            return value
        start = text.find("{", start + 1)
    return {"final": text.strip()}


class Agent:
    def __init__(self, replanner: Replanner, tools: List[Tool], max_steps: int = 6):
        if max_steps < 1:
            raise ValueError("max_steps must be at least 1")
        # The agent prompt is one conversation, not a list of separate tasks.
        self.replanner = Replanner(replanner.engine, replanner.local, replanner.cloud, split=False)
        self.tools = {t.name: t for t in tools}
        self.max_steps = max_steps

        graph = StateGraph(_State)
        graph.add_node("model", self._model)
        graph.add_node("tool", self._tool)
        graph.add_edge(START, "model")
        graph.add_conditional_edges("model", lambda s: "tool" if s["status"] == "running" else END)
        graph.add_conditional_edges("tool", lambda s: "model" if s["status"] == "running" else END)
        self._graph = graph.compile()

    def run(
        self,
        task: str,
        context: PolicyContext,
        session: Optional[MaskingSession] = None,
    ) -> AgentResult:
        state: _State = {
            "context": context,
            "session": session if session is not None else MaskingSession(),
            "task": task,
            "history": [],
            "trace": [],
            "proposal": None,
            "calls": 0,
            "status": "running",
            "answer": None,
        }
        end = self._graph.invoke(state, {"recursion_limit": self.max_steps * 2 + 5})
        return AgentResult(end["status"], end["answer"], end["trace"])

    # ------------------------------------------------------------------

    def _prompt(self, state: _State) -> str:
        tools = "\n".join(
            f"- {t.name}: {t.description} Args: {json.dumps(t.parameters)}" for t in self.tools.values()
        ) or "(none)"
        parts = [_INSTRUCTIONS, f"Tools:\n{tools}", f"Task: {state['task']}"]
        if state["history"]:
            parts.append("So far:\n" + "\n".join(state["history"]))
        return "\n\n".join(parts)

    def _model(self, state: _State) -> Dict[str, Any]:
        result = self.replanner.run(self._prompt(state), state["context"], state["session"])
        trace = state["trace"] + [{
            "kind": "model", "target": s.target, "strategy": s.strategy,
            "model": s.model, "rules": s.rules_matched,
        } for s in result.steps]
        if result.status != "completed":
            return {"status": "blocked", "trace": trace}

        action = parse_action(result.answer or "")
        if "final" in action:
            return {"status": "completed", "answer": str(action["final"]), "trace": trace}
        if state["calls"] >= self.max_steps:
            return {"status": "incomplete", "trace": trace}
        return {"proposal": action, "trace": trace}

    def _tool(self, state: _State) -> Dict[str, Any]:
        proposal = state["proposal"] or {}
        name, args = str(proposal.get("tool")), proposal.get("args") or {}
        update: Dict[str, Any] = {"calls": state["calls"] + 1}
        tool = self.tools.get(name)

        if tool is None or not isinstance(args, dict):
            update["history"] = state["history"] + ["That was not a valid tool call. Use a listed tool."]
            update["trace"] = state["trace"] + [{"kind": "tool", "tool": "unknown", "action": "refuse", "rules": []}]
            return update

        decision = check_tool_call(
            self.replanner.engine, name, args, state["context"],
            external=tool.external, region=tool.region, session=state["session"],
        )
        update["trace"] = state["trace"] + [{
            "kind": "tool", "tool": name, "external": tool.external,
            "action": decision.action, "rules": decision.rules_matched,
        }]

        if decision.action == "refuse":
            note = (f"{name} was refused by policy ({decision.reason}). "
                    "Do not repeat that call; use another way or give your final answer.")
        else:
            try:
                output = str(tool.func(**decision.args))[:_MAX_RESULT_CHARS]
                note = f"{name} {json.dumps(args, default=str)} returned: {output}"
                if tool.output_classification:
                    update["context"] = self._raise_classification(state["context"], tool.output_classification)
            except Exception as e:  # a failing tool must not crash the task
                logger.warning(f"Tool {name} failed: {type(e).__name__}")
                note = f"{name} failed ({type(e).__name__})."
        update["history"] = state["history"] + [note]
        return update

    @staticmethod
    def _raise_classification(context: PolicyContext, level: str) -> PolicyContext:
        current = context.data_classification
        if current and CLASSIFICATION_LEVELS[current] >= CLASSIFICATION_LEVELS[level]:
            return context
        return replace(context, data_classification=level)
