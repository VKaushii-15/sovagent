"""
Detected entities and helpers shared by the detectors and the pseudonymizer.
"""

from dataclasses import dataclass
from typing import Iterable, List

# Every entity type a policy may name in pii_types.
ENTITY_TYPES = (
    "CREDIT_CARD",
    "AADHAAR",
    "PAN",
    "SSN",
    "EMAIL",
    "IP_ADDRESS",
    "PHONE",
    "PERSON",
    "LOCATION",
)

# When two detections overlap, the type earlier in this list wins (checksum-
# validated IDs beat looser patterns), then the higher score, then the longer span.
TYPE_PRIORITY = {t: i for i, t in enumerate(ENTITY_TYPES)}


@dataclass(frozen=True)
class Entity:
    """A span of text detected as one entity type."""

    type: str
    start: int
    end: int
    text: str
    score: float = 1.0
    source: str = "regex"

    def overlaps(self, other: "Entity") -> bool:
        return self.start < other.end and other.start < self.end


def resolve_overlaps(entities: Iterable[Entity]) -> List[Entity]:
    """Keep the best non-overlapping entities, returned in text order."""
    ranked = sorted(
        entities,
        key=lambda e: (TYPE_PRIORITY.get(e.type, len(TYPE_PRIORITY)), -e.score, -(e.end - e.start), e.start),
    )
    kept: List[Entity] = []
    for e in ranked:
        if not any(e.overlaps(k) for k in kept):
            kept.append(e)
    return sorted(kept, key=lambda e: e.start)
