"""
Domain-secret classification for SovAgent.

Flags text that looks like confidential business content rather than
personal data: internal project code names, financial figures, legal
clauses. Policies use it through the contains_domain_secret predicate.

- RuleBasedClassifier (default): deterministic rules, no extra packages.
  FINANCIAL_DATA = a money amount or percentage near a financial term;
  PROJECT_CODE = "Project X" / "Operation X" / "codename X" or a project
  name listed in the policy; LEGAL_CLAUSE = several contract-language cues.
- ZeroShotClassifier (optional): a zero-shot NLI model, used only as an extra
  check for LEGAL_CLAUSE. In our comparison (2026-12-18) zero-shot models
  either flagged ordinary text constantly or missed financial figures
  entirely and took ~8 s per text on CPU, so they are not used for the
  other categories.
- CompositeClassifier: takes the highest score from several classifiers.
"""

import logging
import re
from typing import Dict, Iterable, List, Optional, Sequence

logger = logging.getLogger(__name__)

# Category -> hypothesis used for zero-shot NLI ("This text contains ...").
DOMAIN_SECRET_CATEGORIES: Dict[str, str] = {
    "PROJECT_CODE": "an internal confidential project code name",
    "FINANCIAL_DATA": "confidential company financial figures",
    "LEGAL_CLAUSE": "a clause from a legal contract or agreement",
}

DEFAULT_CLASSIFIER_MODEL = "MoritzLaurer/deberta-v3-base-zeroshot-v2.0"


class SensitivityClassifier:
    """Base class: score text for each domain-secret category (0..1)."""

    name = "base"

    def classify(
        self,
        text: str,
        categories: Optional[Iterable[str]] = None,
        project_names: Sequence[str] = (),
    ) -> Dict[str, float]:
        raise NotImplementedError


# ----------------------------------------------------------------------
# Rules
# ----------------------------------------------------------------------

_AMOUNT = re.compile(
    r"(?:(?:₹|rs\.?|inr|\$|usd|€|eur|£|gbp)\s?\d[\d,]*(?:\.\d+)?(?:\s?(?:crores?|cr|lakhs?|million|mn|m|billion|bn|k))?"
    r"|\b\d[\d,]*(?:\.\d+)?\s?(?:crores?|cr|lakhs?|million|mn|billion|bn)\b"
    r"|\b\d+(?:\.\d+)?\s?%)",
    re.IGNORECASE,
)
_FINANCIAL_TERMS = re.compile(
    r"\b(?:revenue|revenues|profit|profits|loss|losses|ebitda|ebit|margin|margins|earnings|turnover|"
    r"cash|reserves|valuation|budget|forecast|projected|guidance|operating|net income|gross|arr|mrr|"
    r"eps|dividend|capex|opex|burn|runway|fy\d{2,4}|q[1-4]|quarter|quarterly|fiscal|p&l|balance sheet|"
    r"funding|raise|cost|costs|sales)\b",
    re.IGNORECASE,
)
# Keyword in any case, then a Capitalised name ("Project Titan", not "project to").
_PROJECT_PATTERN = re.compile(r"\b(?i:project|operation|codename|code name|code-name)\s+[A-Z][A-Za-z0-9-]+")
_LEGAL_STRONG = re.compile(
    r"\b(?:notwithstanding|hereby|hereinafter|hereunder|indemnif\w*|licensee|licensor|"
    r"governed by the laws|exclusive jurisdiction|force majeure|this agreement|the agreement|"
    r"non-disclosure|confidentiality obligations?|liquidated damages)\b"
    r"|\b(?:section|clause|article)\s+\d+(?:\.\d+)*(?:\([a-z0-9]+\))?",
    re.IGNORECASE,
)
_LEGAL_WEAK = re.compile(
    r"\b(?:shall|party|parties|terminate|termination|written notice|liability|liable|warrant\w*|"
    r"breach|obligations?|pursuant|thereof|herein|covenant\w*|arbitration)\b",
    re.IGNORECASE,
)


def _sentences(text: str) -> List[str]:
    return [s for s in re.split(r"(?<=[.!?;])\s+|\n+", text) if s.strip()]


class RuleBasedClassifier(SensitivityClassifier):
    """Deterministic, explainable domain-secret rules. Scores are 1.0 or 0.0."""

    name = "rules"

    def classify(
        self,
        text: str,
        categories: Optional[Iterable[str]] = None,
        project_names: Sequence[str] = (),
    ) -> Dict[str, float]:
        cats = [c for c in (categories or DOMAIN_SECRET_CATEGORIES) if c in DOMAIN_SECRET_CATEGORIES]
        scores: Dict[str, float] = {}
        if "FINANCIAL_DATA" in cats:
            scores["FINANCIAL_DATA"] = 1.0 if self._financial(text) else 0.0
        if "PROJECT_CODE" in cats:
            scores["PROJECT_CODE"] = 1.0 if self._project(text, project_names) else 0.0
        if "LEGAL_CLAUSE" in cats:
            scores["LEGAL_CLAUSE"] = 1.0 if self._legal(text) else 0.0
        return scores

    @staticmethod
    def _financial(text: str) -> bool:
        # An amount and a financial term in the same sentence.
        return any(_AMOUNT.search(s) and _FINANCIAL_TERMS.search(s) for s in _sentences(text))

    @staticmethod
    def _project(text: str, project_names: Sequence[str]) -> bool:
        if _PROJECT_PATTERN.search(text):
            return True
        return any(
            re.search(r"(?<!\w)" + re.escape(name) + r"(?!\w)", text, re.IGNORECASE)
            for name in project_names if name.strip()
        )

    @staticmethod
    def _legal(text: str) -> bool:
        # One strong cue plus one more cue (strong or weak) in the same sentence.
        for s in _sentences(text):
            strong = {m.group(0).lower() for m in _LEGAL_STRONG.finditer(s)}
            weak = {m.group(0).lower() for m in _LEGAL_WEAK.finditer(s)}
            if strong and len(strong) + len(weak) >= 2:
                return True
        return False


# ----------------------------------------------------------------------
# Optional zero-shot model
# ----------------------------------------------------------------------

class ZeroShotClassifier(SensitivityClassifier):
    """
    Zero-shot NLI classifier (Hugging Face transformers), loaded once per process.

    By default only scores LEGAL_CLAUSE, the one category where it was reliable.
    """

    name = "zero-shot"
    _pipelines: Dict[str, object] = {}

    def __init__(
        self,
        model: str = DEFAULT_CLASSIFIER_MODEL,
        max_chars: int = 2000,
        categories: Sequence[str] = ("LEGAL_CLAUSE",),
    ):
        self.model = model
        self.max_chars = max_chars
        self.allowed = [c for c in categories if c in DOMAIN_SECRET_CATEGORIES]
        if model not in self._pipelines:
            from transformers import pipeline

            self._pipelines[model] = pipeline("zero-shot-classification", model=model, device=-1)
        self._pipe = self._pipelines[model]

    def classify(
        self,
        text: str,
        categories: Optional[Iterable[str]] = None,
        project_names: Sequence[str] = (),
    ) -> Dict[str, float]:
        cats = [c for c in (categories or self.allowed) if c in self.allowed]
        text = text.strip()[: self.max_chars]
        if not cats or not text:
            return {}
        labels = [DOMAIN_SECRET_CATEGORIES[c] for c in cats]
        out = self._pipe(
            text,
            candidate_labels=labels,
            hypothesis_template="This text contains {}.",
            multi_label=True,
        )
        by_label = dict(zip(out["labels"], out["scores"]))
        return {c: round(float(by_label[DOMAIN_SECRET_CATEGORIES[c]]), 4) for c in cats}


class CompositeClassifier(SensitivityClassifier):
    """Highest score per category across several classifiers."""

    def __init__(self, classifiers: Sequence[SensitivityClassifier]):
        self.classifiers = list(classifiers)
        self.name = "+".join(c.name for c in self.classifiers)

    def classify(
        self,
        text: str,
        categories: Optional[Iterable[str]] = None,
        project_names: Sequence[str] = (),
    ) -> Dict[str, float]:
        cats = list(categories) if categories is not None else None
        merged: Dict[str, float] = {}
        for clf in self.classifiers:
            for c, s in clf.classify(text, cats, project_names).items():
                merged[c] = max(merged.get(c, 0.0), s)
        return merged


def build_classifier(mode: str = "rules", model: Optional[str] = None) -> Optional[SensitivityClassifier]:
    """
    mode: "rules" (default), "rules+model" (rules plus the zero-shot model for
    LEGAL_CLAUSE; falls back to rules only if the model can't load), or "off".
    """
    mode = (mode or "rules").lower()
    if mode == "off":
        return None
    if mode == "rules":
        return RuleBasedClassifier()
    if mode == "rules+model":
        try:
            return CompositeClassifier([RuleBasedClassifier(), ZeroShotClassifier(model or DEFAULT_CLASSIFIER_MODEL)])
        except Exception as e:
            logger.warning(f"Zero-shot model unavailable ({e}); using rules only.")
            return RuleBasedClassifier()
    raise ValueError(f"unknown classifier mode {mode!r}; use rules, rules+model or off")
