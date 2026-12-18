"""
Vault holding masking sessions between requests.

A session keeps placeholders consistent across the steps of one task and lets
the answer be restored later. Sessions live in memory only (never written to
disk or logged), belong to one owner, and expire after a period without use.
With several server processes, each has its own vault.
"""

import secrets
import threading
import time
from collections import OrderedDict
from typing import Callable, Optional, Tuple

from sovagent.core.sanitizer.pseudonymizer import MaskingSession


class SessionNotFound(KeyError):
    """No such session for this owner (unknown, expired, deleted or someone else's)."""


class MaskingVault:
    def __init__(
        self,
        ttl_seconds: float = 3600,
        max_sessions: int = 1000,
        clock: Callable[[], float] = time.monotonic,
    ):
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if max_sessions < 1:
            raise ValueError("max_sessions must be at least 1")
        self.ttl_seconds = ttl_seconds
        self.max_sessions = max_sessions
        self._clock = clock
        # id -> (owner, session, expiry); order = least recently used first,
        # which is also soonest-expiring first.
        self._sessions: "OrderedDict[str, Tuple[str, MaskingSession, float]]" = OrderedDict()
        self._lock = threading.Lock()

    def add(self, owner: str, session: Optional[MaskingSession] = None) -> str:
        """Store a session and return its unguessable id."""
        session = session or MaskingSession()
        session_id = secrets.token_urlsafe(24)
        with self._lock:
            self._drop_expired()
            self._sessions[session_id] = (owner, session, self._clock() + self.ttl_seconds)
            while len(self._sessions) > self.max_sessions:
                self._sessions.popitem(last=False)
        return session_id

    def get(self, session_id: str, owner: str) -> MaskingSession:
        """The owner's session; using it restarts its expiry timer."""
        with self._lock:
            session = self._owned(session_id, owner)
            self._sessions[session_id] = (owner, session, self._clock() + self.ttl_seconds)
            self._sessions.move_to_end(session_id)
            return session

    def delete(self, session_id: str, owner: str) -> None:
        with self._lock:
            self._owned(session_id, owner)
            del self._sessions[session_id]

    def __len__(self) -> int:
        with self._lock:
            self._drop_expired()
            return len(self._sessions)

    def _owned(self, session_id: str, owner: str) -> MaskingSession:
        self._drop_expired()
        entry = self._sessions.get(session_id)
        if entry is None or entry[0] != owner:
            raise SessionNotFound("unknown or expired session")
        return entry[1]

    def _drop_expired(self) -> None:
        now = self._clock()
        while self._sessions:
            session_id, (_, _, expiry) = next(iter(self._sessions.items()))
            if expiry > now:
                break
            del self._sessions[session_id]
