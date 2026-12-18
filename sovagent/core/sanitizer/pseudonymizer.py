"""
Masking detected entities with numbered placeholders such as [PERSON_1],
and restoring them afterwards.

The same value always gets the same placeholder within one MaskingSession,
so masked text stays readable and the cloud model can refer to "[PERSON_1]"
consistently. The session keeps the placeholder -> real value mapping so
answers can be restored locally (rehydrated) later.
"""

import re
import threading
from typing import Any, Dict, Iterable, List, Mapping, Tuple, Union

from sovagent.core.sanitizer.entities import Entity
from sovagent.core.sanitizer.transforms import DEFAULT_TRANSFORM, TRANSFORMS

# Models sometimes rewrite a placeholder slightly ("[Person 1]"), so matching
# ignores case and accepts a space or "-" where the "_" was. Brackets are required.
_PLACEHOLDER = re.compile(r"\[\s*([A-Za-z]+(?:[_ -][A-Za-z]+)*?)[_ -](\d+)\s*\]")
_ANY_PLACEHOLDER = re.compile(r"\[[A-Z]+(?:_[A-Z]+)*_(?:\d+|REDACTED)\]")


def _canonical(match: "re.Match[str]") -> str:
    name = re.sub(r"[ -]", "_", match.group(1)).upper()
    return f"[{name}_{int(match.group(2))}]"


class MaskingSession:
    """Placeholder assignments for one piece of work (a prompt, a tool call, a task)."""

    def __init__(self) -> None:
        self._by_value: Dict[Tuple[str, str], str] = {}
        self._by_placeholder: Dict[str, str] = {}
        self._counts: Dict[str, int] = {}
        # Placeholder-like text the user wrote themselves; never assigned, so
        # restoring can't overwrite it with someone's real value.
        self._reserved: set = set()
        self._lock = threading.Lock()

    def placeholder_for(self, entity_type: str, value: str) -> str:
        key = (entity_type, value)
        with self._lock:
            if key not in self._by_value:
                n = self._counts.get(entity_type, 0)
                while True:
                    n += 1
                    ph = f"[{entity_type}_{n}]"
                    if ph not in self._reserved:
                        break
                self._counts[entity_type] = n
                self._by_value[key] = ph
                self._by_placeholder[ph] = value
            return self._by_value[key]

    def reserve(self, text: str) -> None:
        """Keep placeholder-like text already in the input from being reused."""
        found = {_canonical(m) for m in _PLACEHOLDER.finditer(text)}
        with self._lock:
            self._reserved |= found - set(self._by_placeholder)

    def mask(
        self,
        text: str,
        entities: Iterable[Entity],
        types: Union[Iterable[str], Mapping[str, str]],
    ) -> Tuple[str, int]:
        """
        Replace entities of the given types. Returns (masked text, number replaced).

        types is either a collection of entity types (all masked) or a mapping
        of entity type -> transform name ("mask", "redact", ...).
        """
        transforms = dict(types) if isinstance(types, Mapping) else {t: DEFAULT_TRANSFORM for t in types}
        self.reserve(text)
        existing = [m.span() for m in _ANY_PLACEHOLDER.finditer(text)]
        spans: List[Entity] = sorted((e for e in entities if e.type in transforms), key=lambda e: e.start)
        out, last, replaced = [], 0, 0
        for e in spans:
            if e.start < last:  # defensive: skip overlaps
                continue
            if any(e.start < end and start < e.end for start, end in existing):
                continue  # already a placeholder (e.g. a name detector matching "PERSON_1")
            out.append(text[last:e.start])
            out.append(TRANSFORMS[transforms[e.type]](self, e.type, text[e.start:e.end]))
            last = e.end
            replaced += 1
        out.append(text[last:])
        return "".join(out), replaced

    def restore(self, value: Any) -> Any:
        """
        Put real values back into a string, or every string inside dicts/lists.

        Unknown and redacted placeholders are left as they are. Substitution is
        single-pass, so a restored value is never expanded again.
        """
        if isinstance(value, str):
            return _PLACEHOLDER.sub(
                lambda m: self._by_placeholder.get(_canonical(m), m.group(0)), value
            )
        if isinstance(value, dict):
            return {self.restore(k): self.restore(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.restore(v) for v in value]
        return value

    @property
    def counts(self) -> Dict[str, int]:
        """Highest placeholder number used, per entity type."""
        return dict(self._counts)

    @property
    def mapping(self) -> Dict[str, str]:
        """Placeholder -> real value. Sensitive: keep local, never log or send out."""
        return dict(self._by_placeholder)
