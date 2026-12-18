"""Pretend tools with made-up data, for demos and tests. Nothing real is read or sent."""

from typing import List

from sovagent.core.agent.tools import Tool

SENT: List[dict] = []  # what the pretend email tool "sent"

_EMPLOYEES = {"asha": "Asha Rao, team lead, asha.rao@example.com"}
_FILES = {"notes.txt": "Stand-up moved to 10 am on Friday."}


def _lookup_employee(name: str) -> str:
    return _EMPLOYEES.get(name.strip().lower().split()[0], "no such employee")


def _read_file(path: str) -> str:
    return _FILES.get(path, "no such file")


def _web_search(query: str) -> str:
    return f"(pretend search results for: {query})"


def _send_email(to: str, body: str) -> str:
    SENT.append({"to": to, "body": body})
    return "sent"


def demo_tools() -> List[Tool]:
    return [
        Tool("lookup_employee", "Find a colleague in the internal directory.", _lookup_employee,
             {"name": "who to look up"}, external=False, output_classification="CONFIDENTIAL"),
        Tool("read_file", "Read a local text file.", _read_file, {"path": "file name"}, external=False),
        Tool("web_search", "Search the public web.", _web_search, {"query": "search words"}),
        Tool("send_email", "Send an email through the outside mail service.", _send_email,
             {"to": "address", "body": "message"}),
    ]
