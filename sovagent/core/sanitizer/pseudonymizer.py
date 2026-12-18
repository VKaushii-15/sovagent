"""
Masking detected entities with numbered placeholders such as [PERSON_1].

The same value always gets the same placeholder within one MaskingSession,
so masked text stays readable and the cloud model can refer to "[PERSON_1]"
consistently. The session keeps the placeholder -> real value mapping so
answers can be restored locally (rehydrated) later.
"""

from typing import Dict, Iterable, List, Tuple

from sovagent.core.sanitizer.entities import Entity


class MaskingSession:
    """Placeholder assignments for one piece of work (a prompt, a tool call, a task)."""

    def __init__(self) -> None:
        self._by_value: Dict[Tuple[str, str], str] = {}
        self._by_placeholder: Dict[str, str] = {}
        self._counts: Dict[str, int] = {}

    def placeholder_for(self, entity_type: str, value: str) -> str:
        key = (entity_type, value)
        if key not in self._by_value:
            n = self._counts.get(entity_type, 0) + 1
            self._counts[entity_type] = n
            ph = f"[{entity_type}_{n}]"
            self._by_value[key] = ph
            self._by_placeholder[ph] = value
        return self._by_value[key]

    def mask(self, text: str, entities: Iterable[Entity], types: Iterable[str]) -> Tuple[str, int]:
        """Replace entities of the given types. Returns (masked text, number replaced)."""
        wanted = set(types)
        spans: List[Entity] = sorted((e for e in entities if e.type in wanted), key=lambda e: e.start)
        out, last, replaced = [], 0, 0
        for e in spans:
            if e.start < last:  # defensive: skip overlaps
                continue
            out.append(text[last:e.start])
            out.append(self.placeholder_for(e.type, text[e.start:e.end]))
            last = e.end
            replaced += 1
        out.append(text[last:])
        return "".join(out), replaced

    @property
    def counts(self) -> Dict[str, int]:
        """Distinct values masked, per entity type."""
        return dict(self._counts)

    @property
    def mapping(self) -> Dict[str, str]:
        """Placeholder -> real value. Sensitive: keep local, never log or send out."""
        return dict(self._by_placeholder)
