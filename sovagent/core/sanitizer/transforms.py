"""
Transform registry: what happens to a sensitive value when it is sanitized.

- mask:   replaced by a numbered placeholder such as [PERSON_1]. The session
          remembers the real value, so answers can be restored locally.
- redact: replaced by [TYPE_REDACTED]. The value is not kept anywhere and
          can't be restored.

A transform is a function (session, entity_type, value) -> replacement text.
Add your own with register_transform(); policy rules refer to it by name.
"""

from typing import TYPE_CHECKING, Callable, Dict

if TYPE_CHECKING:
    from sovagent.core.sanitizer.pseudonymizer import MaskingSession

Transform = Callable[["MaskingSession", str, str], str]

DEFAULT_TRANSFORM = "mask"


def _mask(session: "MaskingSession", entity_type: str, value: str) -> str:
    return session.placeholder_for(entity_type, value)


def _redact(session: "MaskingSession", entity_type: str, value: str) -> str:
    return f"[{entity_type}_REDACTED]"


TRANSFORMS: Dict[str, Transform] = {"mask": _mask, "redact": _redact}

# Which transform wins when two matched rules cover the same entity type.
_STRICTNESS: Dict[str, int] = {"mask": 1, "redact": 2}


def register_transform(name: str, transform: Transform, strictness: int = 1) -> None:
    if name in TRANSFORMS:
        raise ValueError(f"transform {name!r} is already registered")
    TRANSFORMS[name] = transform
    _STRICTNESS[name] = strictness


def stricter(a: str, b: str) -> str:
    """The more protective of two transform names."""
    return b if _STRICTNESS[b] > _STRICTNESS[a] else a
