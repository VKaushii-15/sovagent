"""
Entity detection for SovAgent.

- RegexDetector: structured identifiers (cards with Luhn, Aadhaar with
  Verhoeff, PAN, SSN, email, IPv4, Indian and US phone numbers). No extra
  dependencies; always available.
- PresidioDetector: names and places (PERSON, LOCATION) using Microsoft
  Presidio with a spaCy model. Needs requirements-phase3.txt and
  `python -m spacy download en_core_web_sm`.
- CompositeDetector: runs several detectors and resolves overlaps.

build_detector("auto") uses Presidio + regex when Presidio is installed and
falls back to regex only otherwise.
"""

import logging
import re
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

from sovagent.core.sanitizer.entities import ENTITY_TYPES, Entity, resolve_overlaps
from sovagent.core.sanitizer.validators import aadhaar_valid, ipv4_valid, luhn_valid

logger = logging.getLogger(__name__)


class EntityDetector:
    """Base class: find entities of the requested types in text."""

    name = "base"
    supported_types: FrozenSet[str] = frozenset()

    def detect(self, text: str, types: Optional[Iterable[str]] = None) -> List[Entity]:
        raise NotImplementedError


# (type, pattern, optional validator). Patterns are compiled once.
_REGEX_RULES: Sequence[Tuple[str, str, Optional[Callable[[str], bool]]]] = (
    # 13-19 digits, optionally grouped with spaces or dashes; Luhn-checked.
    ("CREDIT_CARD", r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])", luhn_valid),
    # 12 digits as 4-4-4, first digit 2-9; Verhoeff-checked.
    ("AADHAAR", r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)", aadhaar_valid),
    # Indian PAN: 5 letters (4th = holder type), 4 digits, 1 letter.
    ("PAN", r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b", None),
    # US SSN with separators; excludes impossible area/group/serial numbers.
    ("SSN", r"\b(?!000|666|9\d\d)\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b", None),
    ("EMAIL", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", None),
    ("IP_ADDRESS", r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ipv4_valid),
    # Indian mobile: optional +91 / 0, then 10 digits starting 6-9.
    ("PHONE", r"(?<![\d+])(?:\+91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}(?!\d)", None),
    # US/NANP style: (555) 123-4567, +1 555-123-4567, 555.123.4567
    ("PHONE", r"(?<![\d+])(?:\+1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\d)", None),
)
_COMPILED = [(t, re.compile(p), v) for t, p, v in _REGEX_RULES]


class RegexDetector(EntityDetector):
    """Pattern + checksum detector for structured identifiers."""

    name = "regex"
    supported_types = frozenset(t for t, _, _ in _REGEX_RULES)

    def detect(self, text: str, types: Optional[Iterable[str]] = None) -> List[Entity]:
        wanted = set(types) if types is not None else set(self.supported_types)
        found: List[Entity] = []
        for etype, pattern, validator in _COMPILED:
            if etype not in wanted:
                continue
            for m in pattern.finditer(text):
                value = m.group(0)
                if validator is not None and not validator(value):
                    continue
                found.append(Entity(etype, m.start(), m.end(), value, 1.0, self.name))
        return resolve_overlaps(found)


class PresidioDetector(EntityDetector):
    """Names and places via Presidio + spaCy (loaded lazily, once per process)."""

    name = "presidio"
    supported_types = frozenset({"PERSON", "LOCATION"})
    _engines: Dict[Tuple[str, str], object] = {}

    def __init__(self, spacy_model: str = "en_core_web_sm", min_score: float = 0.5):
        self.spacy_model = spacy_model
        self.min_score = min_score
        self._analyzer = self._load(spacy_model)

    @classmethod
    def _load(cls, spacy_model: str):
        key = ("en", spacy_model)
        if key not in cls._engines:
            from presidio_analyzer import AnalyzerEngine
            from presidio_analyzer.nlp_engine import NlpEngineProvider

            provider = NlpEngineProvider(nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": spacy_model}],
            })
            cls._engines[key] = AnalyzerEngine(
                nlp_engine=provider.create_engine(), supported_languages=["en"]
            )
        return cls._engines[key]

    def detect(self, text: str, types: Optional[Iterable[str]] = None) -> List[Entity]:
        wanted = sorted(set(types or self.supported_types) & self.supported_types)
        if not wanted or not text.strip():
            return []
        results = self._analyzer.analyze(
            text=text, entities=wanted, language="en", score_threshold=self.min_score
        )
        return resolve_overlaps(
            Entity(r.entity_type, r.start, r.end, text[r.start:r.end], float(r.score), self.name)
            for r in results
        )


class CompositeDetector(EntityDetector):
    """Run several detectors; each handles the types it supports."""

    def __init__(self, detectors: Sequence[EntityDetector]):
        self.detectors = list(detectors)
        self.name = "+".join(d.name for d in self.detectors)
        self.supported_types = frozenset().union(*(d.supported_types for d in self.detectors))

    def detect(self, text: str, types: Optional[Iterable[str]] = None) -> List[Entity]:
        wanted = set(types) if types is not None else set(self.supported_types)
        found: List[Entity] = []
        for d in self.detectors:
            sub = wanted & d.supported_types
            if sub:
                found.extend(d.detect(text, sub))
        return resolve_overlaps(found)


def build_detector(mode: str = "auto", spacy_model: str = "en_core_web_sm") -> EntityDetector:
    """
    mode: "regex", "presidio" (Presidio for names/places + regex for IDs;
    raises if Presidio is unavailable) or "auto" (presidio if possible).
    """
    mode = (mode or "auto").lower()
    if mode == "regex":
        return RegexDetector()
    if mode not in ("auto", "presidio"):
        raise ValueError(f"unknown detector mode {mode!r}")
    try:
        return CompositeDetector([RegexDetector(), PresidioDetector(spacy_model)])
    except Exception as e:
        if mode == "presidio":
            raise
        logger.warning(
            f"Presidio unavailable ({e}); using the regex detector only. "
            "PERSON and LOCATION will not be detected."
        )
        return RegexDetector()


assert set(t for t, _, _ in _REGEX_RULES) | PresidioDetector.supported_types == set(ENTITY_TYPES)
