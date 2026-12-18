"""
Semantic sanitizer: entity detection, domain-secret classification and masking.
"""

from sovagent.core.sanitizer.entities import ENTITY_TYPES, Entity, resolve_overlaps
from sovagent.core.sanitizer.entity_detector import (
    CompositeDetector,
    EntityDetector,
    PresidioDetector,
    RegexDetector,
    build_detector,
)
from sovagent.core.sanitizer.pseudonymizer import MaskingSession
from sovagent.core.sanitizer.sensitivity_classifier import (
    DOMAIN_SECRET_CATEGORIES,
    CompositeClassifier,
    RuleBasedClassifier,
    SensitivityClassifier,
    ZeroShotClassifier,
    build_classifier,
)

__all__ = [
    "ENTITY_TYPES",
    "Entity",
    "resolve_overlaps",
    "EntityDetector",
    "RegexDetector",
    "PresidioDetector",
    "CompositeDetector",
    "build_detector",
    "MaskingSession",
    "DOMAIN_SECRET_CATEGORIES",
    "SensitivityClassifier",
    "RuleBasedClassifier",
    "ZeroShotClassifier",
    "CompositeClassifier",
    "build_classifier",
]
