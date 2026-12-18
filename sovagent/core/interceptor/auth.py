"""
API-key authentication for the SovAgent server.

Who is calling, and with what role, comes from the API key, never from the
request body, so a caller can't claim to be an admin. Each key also carries a
minimum data classification: requests can raise it but never lower it, so an
agent that handles confidential data can't dodge the rules by leaving the
classification out.

Keys file (YAML), e.g. config/api_keys.yaml (keep it out of git):

    keys:
      - user_id: hr-agent
        role: analyst
        min_classification: CONFIDENTIAL
        key_sha256: <sha256 hex of the key>

Only the SHA-256 hash is stored, so a leaked keys file does not leak keys.
Make a new key and its entry with:

    python -m sovagent.core.interceptor.auth --user-id hr-agent --role analyst \
        --min-classification CONFIDENTIAL
"""

import argparse
import hashlib
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from sovagent.core.policy.schema import CLASSIFICATION_LEVELS, Classification


class ApiKeyError(ValueError):
    """The keys file is missing or invalid."""


class Identity(BaseModel):
    """Who a request is from, as established by its API key."""

    model_config = ConfigDict(extra="forbid")

    user_id: str = Field(min_length=1)
    role: str = Field(min_length=1)
    min_classification: Classification = "PUBLIC"


class ApiKeyEntry(Identity):
    key_sha256: str

    @field_validator("key_sha256")
    @classmethod
    def _hex64(cls, v: str) -> str:
        v = v.strip().lower()
        if len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
            raise ValueError("key_sha256 must be a 64-character hex SHA-256 digest")
        return v


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def load_api_keys(path: Union[str, Path]) -> Dict[str, Identity]:
    """Load a keys file. Returns key hash -> Identity."""
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as e:
        raise ApiKeyError(f"{path}: {e}") from e

    entries = raw.get("keys") if isinstance(raw, dict) else None
    if not isinstance(entries, list) or not entries:
        raise ApiKeyError(f"{path}: expected a non-empty 'keys' list")

    keys: Dict[str, Identity] = {}
    for i, item in enumerate(entries):
        try:
            entry = ApiKeyEntry.model_validate(item)
        except ValidationError as e:
            raise ApiKeyError(f"{path}: entry {i}: {e}") from e
        if entry.key_sha256 in keys:
            raise ApiKeyError(f"{path}: entry {i}: duplicate key")
        keys[entry.key_sha256] = Identity(
            user_id=entry.user_id, role=entry.role, min_classification=entry.min_classification
        )
    return keys


def authenticate(key: Optional[str], keys: Dict[str, Identity]) -> Optional[Identity]:
    """Return the identity for a presented key, or None if unknown."""
    if not key:
        return None
    return keys.get(hash_key(key))


def effective_metadata(identity: Identity, metadata: Dict[str, Any]) -> Dict[str, Any]:
    """
    Merge request metadata with the caller's identity.

    user_id and user_role always come from the identity. data_classification
    is the stricter of the request's value and the identity's minimum.
    Raises ValueError for an unknown classification.
    """
    merged = dict(metadata)
    merged["user_id"] = identity.user_id
    merged["user_role"] = identity.role

    requested = metadata.get("data_classification")
    if requested is not None and requested not in CLASSIFICATION_LEVELS:
        raise ValueError(
            f"unknown data_classification {requested!r}; "
            f"expected one of {list(CLASSIFICATION_LEVELS)}"
        )
    floor = identity.min_classification
    if requested is None or CLASSIFICATION_LEVELS[requested] < CLASSIFICATION_LEVELS[floor]:
        merged["data_classification"] = floor
    return merged


def _main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Generate a SovAgent API key and its keys-file entry.")
    parser.add_argument("--user-id", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--min-classification", default="PUBLIC", choices=list(CLASSIFICATION_LEVELS))
    args = parser.parse_args(argv)

    key = "sov_" + secrets.token_urlsafe(32)
    entry = {
        "user_id": args.user_id,
        "role": args.role,
        "min_classification": args.min_classification,
        "key_sha256": hash_key(key),
    }
    print("API key (give this to the caller; it is not stored anywhere):")
    print(f"  {key}\n")
    print("Add this entry under 'keys:' in your keys file:")
    print(yaml.safe_dump([entry], sort_keys=False).rstrip())


if __name__ == "__main__":
    _main()
