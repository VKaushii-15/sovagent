"""
Tests for detection, classification and masking.

Regex/validator/masking tests always run. Presidio and classifier tests run
only when those packages (requirements-phase3.txt) and models are available.
"""

import importlib.util
import os

import pytest

from sovagent.core.policy.policy_engine import PolicyCapabilityError, PolicyContext, PolicyEngine, VerdictType
from sovagent.core.sanitizer import (
    CompositeDetector,
    Entity,
    EntityDetector,
    CompositeClassifier,
    MaskingSession,
    RegexDetector,
    RuleBasedClassifier,
    SensitivityClassifier,
    build_classifier,
    build_detector,
    resolve_overlaps,
)
from sovagent.core.sanitizer.validators import aadhaar_valid, ipv4_valid, luhn_valid, verhoeff_valid


# ----------------------------------------------------------------------
# Validators
# ----------------------------------------------------------------------

@pytest.mark.parametrize("number,ok", [
    ("4532-1234-5678-9014", True),
    ("4532 1234 5678 9012", False),
    ("4111111111111111", True),
    ("1234567890123", False),
    ("4111", False),
])
def test_luhn(number, ok):
    assert luhn_valid(number) is ok


def test_verhoeff_and_aadhaar():
    assert verhoeff_valid("2363")  # standard Verhoeff example (236 + check digit 3)
    assert not verhoeff_valid("2364")
    assert aadhaar_valid("2345 6789 0124")
    assert not aadhaar_valid("2345 6789 0123")  # bad checksum
    assert not aadhaar_valid("1345 6789 0124")  # can't start with 0/1


def test_ipv4():
    assert ipv4_valid("10.0.0.12")
    assert not ipv4_valid("999.1.1.1")


# ----------------------------------------------------------------------
# Regex detector
# ----------------------------------------------------------------------

def types_in(text, types=None):
    return [(e.type, e.text) for e in RegexDetector().detect(text, types)]


@pytest.mark.parametrize("text,expected", [
    ("card 4532-1234-5678-9014 ok", [("CREDIT_CARD", "4532-1234-5678-9014")]),
    ("card 4111 1111 1111 1111", [("CREDIT_CARD", "4111 1111 1111 1111")]),
    ("aadhaar 2345 6789 0124", [("AADHAAR", "2345 6789 0124")]),
    ("PAN ABCPE1234F filed", [("PAN", "ABCPE1234F")]),
    ("ssn 123-45-6789", [("SSN", "123-45-6789")]),
    ("mail asha.rao@bank.co.in", [("EMAIL", "asha.rao@bank.co.in")]),
    ("from 10.1.2.3", [("IP_ADDRESS", "10.1.2.3")]),
    ("call +91 98765 43210", [("PHONE", "+91 98765 43210")]),
    ("call 9876543210", [("PHONE", "9876543210")]),
    ("call (555) 123-4567", [("PHONE", "(555) 123-4567")]),
])
def test_regex_detects(text, expected):
    assert types_in(text) == expected


@pytest.mark.parametrize("text", [
    "order 4532-1234-5678-9012",      # fails Luhn
    "aadhaar 2345 6789 0123",         # fails Verhoeff
    "invoice 123456789",              # 9 digits without separators is not an SSN
    "ssn 987-65-4321",                # 9xx area numbers are never issued
    "ssn 000-12-3456",
    "version 999.1.1.1",              # not a valid IPv4
    "pan abcpe1234f",                 # PAN is upper case
    "PAN ABCDE1234F",                 # 4th letter must be a valid holder type
    "ticket 12345",
])
def test_regex_ignores_false_positives(text):
    assert types_in(text) == []


def test_regex_respects_requested_types():
    text = "ssn 123-45-6789 mail a@b.com"
    assert types_in(text, ["EMAIL"]) == [("EMAIL", "a@b.com")]


def test_card_beats_phone_on_overlap():
    # A valid card number also contains phone-shaped digit runs.
    assert [t for t, _ in types_in("pay 4111 1111 1111 1111")] == ["CREDIT_CARD"]


def test_resolve_overlaps_prefers_priority_then_score():
    a = Entity("PHONE", 0, 10, "x" * 10, 0.9)
    b = Entity("CREDIT_CARD", 2, 18, "y" * 16, 0.5)
    c = Entity("PERSON", 20, 25, "Asha", 0.7)
    d = Entity("PERSON", 21, 24, "sha", 0.9)
    assert resolve_overlaps([a, b, c, d]) == [b, d]


# ----------------------------------------------------------------------
# Masking
# ----------------------------------------------------------------------

def test_masking_session_consistent_placeholders():
    s = MaskingSession()
    text = "Asha met Ravi; Asha paid."
    ents = [Entity("PERSON", 0, 4, "Asha"), Entity("PERSON", 9, 13, "Ravi"), Entity("PERSON", 15, 19, "Asha")]
    masked, n = s.mask(text, ents, ["PERSON"])
    assert masked == "[PERSON_1] met [PERSON_2]; [PERSON_1] paid."
    assert n == 3
    assert s.counts == {"PERSON": 2}
    assert s.mapping == {"[PERSON_1]": "Asha", "[PERSON_2]": "Ravi"}


def test_masking_only_requested_types():
    s = MaskingSession()
    masked, n = s.mask("a b", [Entity("PERSON", 0, 1, "a"), Entity("LOCATION", 2, 3, "b")], ["LOCATION"])
    assert (masked, n) == ("a [LOCATION_1]", 1)


# ----------------------------------------------------------------------
# Engine with fake detector / classifier (no heavy packages needed)
# ----------------------------------------------------------------------

class FakeNameDetector(EntityDetector):
    """Treats capitalised words from a fixed list as PERSON / LOCATION."""

    name = "fake-ner"
    supported_types = frozenset({"PERSON", "LOCATION"})
    PEOPLE = {"Asha", "Ravi"}
    PLACES = {"Mumbai"}

    def detect(self, text, types=None):
        wanted = set(types or self.supported_types)
        out, i = [], 0
        for word in text.replace(",", " ").replace(".", " ").split():
            start = text.index(word, i)
            i = start + len(word)
            if word in self.PEOPLE and "PERSON" in wanted:
                out.append(Entity("PERSON", start, i, word, 0.9, self.name))
            if word in self.PLACES and "LOCATION" in wanted:
                out.append(Entity("LOCATION", start, i, word, 0.9, self.name))
        return out


class FakeClassifier(SensitivityClassifier):
    name = "fake-classifier"

    def __init__(self):
        self.calls = 0

    def classify(self, text, categories=None, project_names=()):
        self.calls += 1
        return {"PROJECT_CODE": 0.95 if "Project Titan" in text else 0.05, "FINANCIAL_DATA": 0.1}


NAMES_RULE = {"id": "names", "predicate": "contains_pii", "pii_types": ["PERSON", "LOCATION"], "action": "sanitize"}
SECRET_RULE = {"id": "secrets", "predicate": "contains_domain_secret", "categories": ["PROJECT_CODE"],
               "threshold": 0.85, "action": "local_fallback"}


def full_engine(classifier=None):
    return PolicyEngine(
        detector=CompositeDetector([RegexDetector(), FakeNameDetector()]),
        classifier=classifier or FakeClassifier(),
    )


class TestCapabilityChecks:
    def test_regex_engine_refuses_person_rule(self):
        engine = PolicyEngine()
        assert engine.load_policy("p", {"name": "x", "rules": [NAMES_RULE]}) is False
        assert engine.list_policies() == []

    def test_engine_without_classifier_refuses_secret_rule(self):
        assert PolicyEngine(classifier=None).load_policy("p", {"name": "x", "rules": [SECRET_RULE]}) is False

    def test_load_path_raises_capability_error(self, tmp_path):
        f = tmp_path / "p.yaml"
        f.write_text("name: x\nrules:\n  - {id: n, predicate: contains_pii, pii_types: [PERSON]}\n")
        with pytest.raises(PolicyCapabilityError, match="PERSON"):
            PolicyEngine().load_policy_path(f)

    def test_full_engine_accepts_both(self):
        assert full_engine().load_policy("p", {"name": "x", "rules": [NAMES_RULE, SECRET_RULE]})


class TestEngineWithNames:
    def test_names_masked_in_prompt(self):
        engine = full_engine()
        engine.load_policy("p", {"name": "x", "rules": [NAMES_RULE]})
        v = engine.evaluate("Asha moved to Mumbai, Asha said.", PolicyContext())
        assert v.verdict_type == VerdictType.SANITIZED
        assert v.sanitized_prompt == "[PERSON_1] moved to [LOCATION_1], [PERSON_1] said."
        assert v.pseudonym_map == {"[PERSON_1]": "Asha", "[LOCATION_1]": "Mumbai"}
        assert v.metadata["redactions"] == {"PERSON": 1, "LOCATION": 1}

    def test_pseudonym_map_not_in_repr(self):
        engine = full_engine()
        engine.load_policy("p", {"name": "x", "rules": [NAMES_RULE]})
        v = engine.evaluate("Asha", PolicyContext())
        assert "Asha" not in repr(v)

    def test_names_masked_in_tool_args_with_shared_placeholders(self):
        engine = full_engine()
        engine.load_policy("p", {"name": "x", "rules": [NAMES_RULE]})
        v = engine.evaluate_tool_call(
            "send_email", {"to": "Ravi", "body": "Hi Ravi, Asha here", "n": 1}, PolicyContext()
        )
        assert v.sanitized_args == {"to": "[PERSON_1]", "body": "Hi [PERSON_1], [PERSON_2] here", "n": 1}

    def test_name_in_tool_name_blocks(self):
        engine = full_engine()
        engine.load_policy("p", {"name": "x", "rules": [NAMES_RULE]})
        v = engine.evaluate_tool_call("Asha", {"q": "Ravi"}, PolicyContext())
        assert v.verdict_type == VerdictType.BLOCKED

    def test_raw_values_not_in_metadata(self):
        engine = full_engine()
        engine.load_policy("p", {"name": "x", "rules": [NAMES_RULE]})
        v = engine.evaluate("Asha in Mumbai", PolicyContext())
        assert "Asha" not in str(v.metadata) and "Mumbai" not in str(v.metadata)


class TestEngineWithClassifier:
    def test_secret_goes_local(self):
        engine = full_engine()
        engine.load_policy("p", {"name": "x", "rules": [SECRET_RULE]})
        v = engine.evaluate("Status of Project Titan launch", PolicyContext())
        assert v.verdict_type == VerdictType.REPLAN
        assert v.metadata["domain_secrets"]["PROJECT_CODE"] == 0.95

    def test_below_threshold_permitted(self):
        engine = full_engine()
        engine.load_policy("p", {"name": "x", "rules": [SECRET_RULE]})
        assert engine.evaluate("lunch menu", PolicyContext()).verdict_type == VerdictType.PERMITTED

    def test_classifier_not_called_without_secret_rules(self):
        clf = FakeClassifier()
        engine = full_engine(clf)
        engine.load_policy("p", {"name": "x", "rules": [NAMES_RULE]})
        engine.evaluate("anything", PolicyContext())
        assert clf.calls == 0

    def test_tool_args_classified(self):
        engine = full_engine()
        engine.load_policy("p", {"name": "x", "rules": [SECRET_RULE]})
        v = engine.evaluate_tool_call("post", {"text": "Project Titan numbers"}, PolicyContext())
        assert v.verdict_type == VerdictType.REPLAN

    def test_detector_failure_blocks(self):
        class Broken(RegexDetector):
            def detect(self, text, types=None):
                raise RuntimeError("model crashed")

        engine = PolicyEngine(detector=Broken())
        engine.load_policy("p", {"name": "x", "rules": [
            {"id": "s", "predicate": "contains_pii", "pii_types": ["SSN"], "action": "sanitize"}]})
        assert not engine.evaluate("hello", PolicyContext()).allowed


def test_build_detector_regex_mode():
    assert build_detector("regex").name == "regex"


def test_build_detector_rejects_unknown_mode():
    with pytest.raises(ValueError):
        build_detector("magic")


# ----------------------------------------------------------------------
# Real Presidio / classifier (only with requirements-phase3.txt installed)
# ----------------------------------------------------------------------

def _presidio_ready():
    if importlib.util.find_spec("presidio_analyzer") is None or importlib.util.find_spec("spacy") is None:
        return False
    import spacy.util
    return spacy.util.is_package("en_core_web_sm")


presidio = pytest.mark.skipif(not _presidio_ready(), reason="Presidio + en_core_web_sm not installed")
transformers_ready = pytest.mark.skipif(
    importlib.util.find_spec("transformers") is None, reason="transformers not installed"
)


@presidio
class TestRealPresidio:
    @pytest.fixture(scope="class")
    def detector(self):
        return build_detector("presidio")

    def test_finds_people_and_places(self, detector):
        text = "Please email Asha Rao in Mumbai about the refund."
        found = {(e.type, e.text) for e in detector.detect(text)}
        assert ("PERSON", "Asha Rao") in found
        assert ("LOCATION", "Mumbai") in found

    def test_ids_still_from_regex(self, detector):
        found = {(e.type, e.text) for e in detector.detect("PAN ABCPE1234F, card 4111 1111 1111 1111")}
        assert ("PAN", "ABCPE1234F") in found
        assert ("CREDIT_CARD", "4111 1111 1111 1111") in found

    def test_extended_policy_loads_and_masks(self, detector):
        from pathlib import Path
        root = Path(__file__).resolve().parents[2] / "policies"
        engine = PolicyEngine(detector=detector)
        engine.load_policy_path(root / "default.yaml")
        engine.load_policy_path(root / "extended")
        v = engine.evaluate("Reply to Asha Rao (asha@bank.in) in Mumbai", PolicyContext())
        assert v.verdict_type == VerdictType.SANITIZED
        assert "Asha" not in v.sanitized_prompt and "Mumbai" not in v.sanitized_prompt
        assert "[EMAIL_1]" in v.sanitized_prompt


model_tests = pytest.mark.skipif(
    importlib.util.find_spec("transformers") is None or os.environ.get("SOVAGENT_RUN_MODEL_TESTS") != "1",
    reason="set SOVAGENT_RUN_MODEL_TESTS=1 (downloads ~700 MB, ~8 s per check on CPU)",
)


@model_tests
class TestRealZeroShotModel:
    @pytest.fixture(scope="class")
    def classifier(self):
        from sovagent.core.sanitizer import ZeroShotClassifier
        return ZeroShotClassifier()

    def test_only_scores_legal_by_default(self, classifier):
        scores = classifier.classify("Hello there")
        assert set(scores) == {"LEGAL_CLAUSE"}
        assert 0.0 <= scores["LEGAL_CLAUSE"] <= 1.0

    def test_legal_text_scores_higher_than_small_talk(self, classifier):
        legal = classifier.classify(
            "Notwithstanding Section 4.2(a), the Licensee shall indemnify the Licensor against all claims."
        )["LEGAL_CLAUSE"]
        chat = classifier.classify("Shall we get lunch at one?")["LEGAL_CLAUSE"]
        assert legal > 0.85 > chat


# ----------------------------------------------------------------------
# Rule-based domain-secret classifier
# ----------------------------------------------------------------------

def secret_cats(text, names=()):
    scores = RuleBasedClassifier().classify(text, project_names=names)
    return sorted(c for c, s in scores.items() if s == 1.0)


@pytest.mark.parametrize("text,expected", [
    ("Q3 revenue was Rs 412.6 crore with an EBITDA margin of 18.2%.", ["FINANCIAL_DATA"]),
    ("Net loss widened to $3.4M while cash reserves fell to $11M.", ["FINANCIAL_DATA"]),
    ("Projected FY27 operating profit is 96 crore before tax.", ["FINANCIAL_DATA"]),
    ("Budget for next year: ₹2,40,000.", ["FINANCIAL_DATA"]),
    ("Keep Operation Bluebird under wraps.", ["PROJECT_CODE"]),
    ("Project Titan ships in March.", ["PROJECT_CODE"]),
    ("codename Nightjar is delayed", ["PROJECT_CODE"]),
    ("Notwithstanding Section 4.2(a), the Licensee shall indemnify the Licensor.", ["LEGAL_CLAUSE"]),
    ("This Agreement shall be governed by the laws of India.", ["LEGAL_CLAUSE"]),
    ("Either party may terminate this Agreement upon thirty days written notice.", ["LEGAL_CLAUSE"]),
])
def test_rules_catch(text, expected):
    assert secret_cats(text) == expected


@pytest.mark.parametrize("text", [
    "Shall we get lunch at one?",
    "You shall not pass, said the wizard.",
    "Our project to repaint the office starts Monday.",
    "The shirt is 20% off this weekend.",
    "I walked 5 km and it cost me nothing.",
    "India won the match by 120 runs in Mumbai.",
    "Please send the quarterly newsletter to the team.",
    "Revenue is an important metric.",          # financial term, no amount
    "The amount is $40.",                        # amount, no financial term
])
def test_rules_ignore_ordinary_text(text):
    assert secret_cats(text) == []


def test_project_names_from_policy():
    assert secret_cats("The Alpha-7 prototype passed review.") == []
    assert secret_cats("The Alpha-7 prototype passed review.", ["Alpha-7"]) == ["PROJECT_CODE"]
    assert secret_cats("the alpha-7 build", ["Alpha-7"]) == ["PROJECT_CODE"]  # case-insensitive
    assert secret_cats("Alpha-77 is different", ["Alpha-7"]) == []           # whole words only


def test_financial_needs_amount_and_term_in_same_sentence():
    assert secret_cats("Revenue grew. The cat weighs 5 kg and costs nothing.") == []


def test_composite_takes_max():
    class Half(SensitivityClassifier):
        name = "half"
        def classify(self, text, categories=None, project_names=()):
            return {"LEGAL_CLAUSE": 0.5, "PROJECT_CODE": 0.5}

    comp = CompositeClassifier([RuleBasedClassifier(), Half()])
    scores = comp.classify("Project Titan", ["PROJECT_CODE", "LEGAL_CLAUSE"])
    assert scores == {"PROJECT_CODE": 1.0, "LEGAL_CLAUSE": 0.5}
    assert comp.name == "rules+half"


def test_build_classifier_modes():
    assert build_classifier("rules").name == "rules"
    assert build_classifier("off") is None
    with pytest.raises(ValueError):
        build_classifier("magic")


def test_default_engine_has_rule_classifier_and_project_names_flow():
    engine = PolicyEngine()
    assert engine.capabilities()["classifier"] == "rules"
    assert engine.load_policy("p", {"name": "x", "rules": [{
        "id": "s", "predicate": "contains_domain_secret", "project_names": ["Falcon-2"],
        "action": "local_fallback"}]})
    assert engine.evaluate("move to the Falcon-2 cluster", PolicyContext()).verdict_type == VerdictType.REPLAN
    assert engine.evaluate("move to the new cluster", PolicyContext()).verdict_type == VerdictType.PERMITTED


def test_default_policy_keeps_financials_local():
    from pathlib import Path
    engine = PolicyEngine()
    engine.load_policy_path(Path(__file__).resolve().parents[2] / "policies" / "default.yaml")
    v = engine.evaluate("Draft a note: Q3 revenue was Rs 412.6 crore.", PolicyContext())
    assert v.verdict_type == VerdictType.REPLAN
    assert "domain-secrets-local" in v.metadata["rules_matched"]
