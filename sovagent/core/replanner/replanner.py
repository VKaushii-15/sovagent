"""
Adaptive re-planner.

For each request it tries, in order:

1. cloud   - send as is, if policy permits it for that model
2. mask    - send a masked copy and restore the real values in the answer
3. split   - if the request is a numbered list of separate tasks, route each
             one on its own, so only the sensitive ones stay local
4. local   - run on the local model
5. block   - when a rule blocks it, or nothing allowed can run it

Data only ever moves from the cloud plan to the local one, never back.
"""

import logging
import re
from dataclasses import dataclass, field, replace
from typing import List, Optional, Tuple

from sovagent.core.executor.base import ExecutorError, ModelExecutor
from sovagent.core.policy.policy_engine import (
    PolicyContext,
    PolicyEngine,
    PolicyVerdict,
    VerdictType,
)
from sovagent.core.sanitizer.pseudonymizer import MaskingSession

logger = logging.getLogger(__name__)

_TASK_LINE = re.compile(r"^\s*\d{1,2}[.)]\s+")
# Wording that suggests one task depends on another; such lists aren't split.
_DEPENDENT = re.compile(
    r"\b(?:above|previous|preceding|earlier|step\s+\d+|task\s+\d+|item\s+\d+|"
    r"(?:that|the|this)\s+(?:result|answer|output|summary))\b",
    re.IGNORECASE,
)


@dataclass
class PlanStep:
    """What happened to one request or sub-task. Holds no prompt text or real values."""

    target: str                 # "cloud", "local" or "blocked"
    strategy: str               # "cloud", "mask", "local" or "block"
    model: Optional[str]
    reason: str
    rules_matched: List[str] = field(default_factory=list)
    redactions: dict = field(default_factory=dict)


@dataclass
class PlanResult:
    status: str                 # "completed" or "blocked"
    strategy: str               # "cloud", "mask", "split", "local" or "block"
    answer: Optional[str]       # real values already restored
    steps: List[PlanStep] = field(default_factory=list)


def split_tasks(prompt: str) -> Optional[Tuple[str, List[str]]]:
    """
    Split "intro\\n1. ...\\n2. ..." into (intro, tasks). Returns None unless there
    are at least two numbered tasks that look independent of each other.
    """
    intro: List[str] = []
    tasks: List[List[str]] = []
    for line in prompt.splitlines():
        if _TASK_LINE.match(line):
            tasks.append([_TASK_LINE.sub("", line)])
        elif tasks:
            tasks[-1].append(line)
        else:
            intro.append(line)
    joined = ["\n".join(t).strip() for t in tasks]
    joined = [t for t in joined if t]
    if len(joined) < 2 or any(_DEPENDENT.search(t) for t in joined):
        return None
    return "\n".join(intro).strip(), joined


class Replanner:
    def __init__(
        self,
        policy_engine: PolicyEngine,
        local: ModelExecutor,
        cloud: Optional[ModelExecutor] = None,
        split: bool = True,
    ):
        if local.region.upper() != "LOCAL":
            raise ValueError("the local executor must have region 'LOCAL'")
        self.engine = policy_engine
        self.local = local
        self.cloud = cloud
        self.split = split

    def run(
        self,
        prompt: str,
        context: PolicyContext,
        session: Optional[MaskingSession] = None,
    ) -> PlanResult:
        session = session if session is not None else MaskingSession()
        verdict = self._check(prompt, context, self.cloud or self.local, session)

        if verdict.verdict_type == VerdictType.BLOCKED:
            return self._blocked([self._step("blocked", "block", None, verdict)])

        if verdict.verdict_type == VerdictType.REPLAN and self.split and self._cloud_ready():
            parts = split_tasks(prompt)
            if parts:
                result = self._run_split(parts, context, session)
                if result is not None:
                    return result

        return self._run_one(prompt, context, session, verdict)

    # ------------------------------------------------------------------

    def _check(
        self,
        prompt: str,
        context: PolicyContext,
        executor: ModelExecutor,
        session: MaskingSession,
    ) -> PolicyVerdict:
        ctx = replace(context, target_model=executor.model, target_region=executor.region)
        return self.engine.evaluate(prompt, ctx, "prompt", masking_session=session)

    def _cloud_ready(self) -> bool:
        return self.cloud is not None and self.cloud.available()

    def _run_one(
        self,
        prompt: str,
        context: PolicyContext,
        session: MaskingSession,
        verdict: PolicyVerdict,
    ) -> PlanResult:
        """Route one piece of text given its verdict for the cloud model."""
        steps: List[PlanStep] = []
        if self._cloud_ready() and verdict.verdict_type in (VerdictType.PERMITTED, VerdictType.SANITIZED):
            strategy, outgoing = "cloud", prompt
            if verdict.verdict_type == VerdictType.SANITIZED:
                strategy, outgoing = "mask", verdict.sanitized_prompt
            # Masked text is checked again: nothing may leave that policy wouldn't allow.
            if outgoing and (strategy == "cloud" or self._is_clean(outgoing, context, session)):
                try:
                    answer = self.cloud.generate(outgoing)
                    steps.append(self._step("cloud", strategy, self.cloud.model, verdict))
                    return PlanResult("completed", strategy, session.restore(answer), steps)
                except ExecutorError as e:
                    logger.warning(f"Cloud model failed, using the local model: {e}")

        return self._run_local(prompt, context, session)

    def _is_clean(self, masked: str, context: PolicyContext, session: MaskingSession) -> bool:
        again = self._check(masked, context, self.cloud, session)
        return again.verdict_type == VerdictType.PERMITTED

    def _run_local(self, prompt: str, context: PolicyContext, session: MaskingSession) -> PlanResult:
        verdict = self._check(prompt, context, self.local, session)
        if not verdict.allowed:
            return self._blocked([self._step("blocked", "block", None, verdict)])
        try:
            answer = self.local.generate(prompt)  # original text: it stays on our machine
        except ExecutorError as e:
            logger.error(f"Local model failed; blocking: {e}")
            step = self._step("blocked", "block", self.local.model, verdict)
            step.reason = f"{step.reason}; local model unavailable"
            return self._blocked([step])
        return PlanResult("completed", "local", answer, [self._step("local", "local", self.local.model, verdict)])

    def _run_split(
        self,
        parts: Tuple[str, List[str]],
        context: PolicyContext,
        session: MaskingSession,
    ) -> Optional[PlanResult]:
        """Route each task separately. None if splitting wouldn't send anything to the cloud."""
        intro, tasks = parts
        prompts = [f"{intro}\n{t}".strip() for t in tasks]
        for p in prompts:
            session.reserve(p)
        verdicts = [self._check(p, context, self.cloud, session) for p in prompts]
        if any(v.verdict_type == VerdictType.BLOCKED for v in verdicts):
            return self._blocked([self._step("blocked", "block", None, v)
                                  for v in verdicts if v.verdict_type == VerdictType.BLOCKED])
        if all(v.verdict_type == VerdictType.REPLAN for v in verdicts):
            return None

        answers: List[str] = []
        steps: List[PlanStep] = []
        for number, (p, verdict) in enumerate(zip(prompts, verdicts), start=1):
            result = self._run_one(p, context, session, verdict)
            steps.extend(result.steps)
            if result.status != "completed":
                return self._blocked(steps)
            answers.append(f"{number}. {result.answer}")
        return PlanResult("completed", "split", "\n\n".join(answers), steps)

    @staticmethod
    def _step(target: str, strategy: str, model: Optional[str], verdict: PolicyVerdict) -> PlanStep:
        return PlanStep(
            target=target,
            strategy=strategy,
            model=model,
            reason=verdict.reason,
            rules_matched=list(verdict.metadata.get("rules_matched", [])),
            redactions=dict(verdict.metadata.get("redactions", {})),
        )

    @staticmethod
    def _blocked(steps: List[PlanStep]) -> PlanResult:
        return PlanResult("blocked", "block", None, steps)
