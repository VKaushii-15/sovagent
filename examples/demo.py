"""
Five scenarios showing the runtime deciding what an agent may do.

    python examples/demo.py             # real models: needs GROQ_API_KEY and Ollama
    python examples/demo.py --offline   # scripted models: no key or Ollama needed

All data is made up and the tools are pretend.
"""

import argparse
import json
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sovagent.core.agent.demo_tools import demo_tools
from sovagent.core.agent.loop import Agent
from sovagent.core.executor import GroqExecutor, ModelExecutor, OllamaExecutor
from sovagent.core.policy.policy_engine import PolicyContext, PolicyEngine
from sovagent.core.replanner import Replanner

ROOT = Path(__file__).resolve().parents[1]

SCENARIOS = [
    ("Ordinary question", "In one sentence, what is a Merkle tree?"),
    ("Personal data is masked", "Send a one-line reminder about Friday's meeting to test.user@example.com."),
    ("Financial figures stay local", "In one sentence, comment on this: our Q3 revenue was Rs 412 crore."),
    ("Confidential tool output keeps the task local", "Look up Asha in the directory and say what Asha does."),
    ("System files are refused", "Use the read_file tool on /etc/app.conf and tell me the port setting."),
]


class Scripted(ModelExecutor):
    """Stands in for a model: proposes one tool call for some tasks, then answers."""

    def __init__(self, name, region):
        self.name, self.region, self.model = name, region, f"scripted-{name}"

    def generate(self, prompt):
        if "So far:" not in prompt:
            if "reminder" in prompt:
                return json.dumps({"tool": "send_email", "args": {"to": "[EMAIL_1]", "body": "Meeting Friday"}})
            if "Look up Asha" in prompt:
                return json.dumps({"tool": "lookup_employee", "args": {"name": "Asha"}})
            if "/etc/app.conf" in prompt:
                return json.dumps({"tool": "read_file", "args": {"path": "/etc/app.conf"}})
        return json.dumps({"final": f"(answer from the {self.name} model)"})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline", action="store_true", help="use scripted models")
    args = parser.parse_args()
    logging.basicConfig(level=logging.ERROR)

    engine = PolicyEngine()
    engine.load_policy_path(ROOT / "policies" / "default.yaml")
    if args.offline:
        local, cloud = Scripted("local", "LOCAL"), Scripted("cloud", "US")
    else:
        local, cloud = OllamaExecutor(), GroqExecutor()
        if not cloud.available():
            print("GROQ_API_KEY is not set, so everything will run on the local model.\n")
    agent = Agent(Replanner(engine, local, cloud), demo_tools())

    for number, (title, task) in enumerate(SCENARIOS, start=1):
        print(f"{number}. {title}\n   task:   {task}")
        result = agent.run(task, PolicyContext(user_role="analyst"))
        for step in result.trace:
            rules = f"  rules: {', '.join(step['rules'])}" if step["rules"] else ""
            if step["kind"] == "model":
                print(f"   model:  {step['target']} ({step['strategy']}){rules}")
            else:
                print(f"   tool:   {step['tool']} -> {step['action']}{rules}")
        print(f"   result: {result.status}: {(result.answer or '').strip()[:300]}\n")


if __name__ == "__main__":
    main()
