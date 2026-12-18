"""
Tests for API-key loading and identity handling.
"""

import pytest

from sovagent.core.interceptor.auth import (
    ApiKeyError,
    Identity,
    _main,
    authenticate,
    effective_metadata,
    hash_key,
    load_api_keys,
)


def write_keys(tmp_path, body):
    f = tmp_path / "keys.yaml"
    f.write_text(body)
    return f


def test_load_and_authenticate(tmp_path):
    f = write_keys(tmp_path, f"""
keys:
  - user_id: a
    role: analyst
    key_sha256: {hash_key("k1")}
""")
    keys = load_api_keys(f)
    assert authenticate("k1", keys) == Identity(user_id="a", role="analyst")
    assert authenticate("k2", keys) is None
    assert authenticate(None, keys) is None
    assert authenticate("", keys) is None


def test_hash_is_case_insensitive_in_file(tmp_path):
    f = write_keys(tmp_path, f"keys:\n  - {{user_id: a, role: r, key_sha256: {hash_key('k').upper()}}}\n")
    assert authenticate("k", load_api_keys(f)) is not None


@pytest.mark.parametrize("body", [
    "",
    "keys: []",
    "keys:\n  - {user_id: a, role: r, key_sha256: tooshort}",
    "keys:\n  - {user_id: a, key_sha256: " + "0" * 64 + "}",
    "keys:\n  - {user_id: a, role: r, min_classification: SECRET, key_sha256: " + "0" * 64 + "}",
    "keys:\n  - {user_id: a, role: r, extra: 1, key_sha256: " + "0" * 64 + "}",
    "keys:\n  - {user_id: a, role: r, key_sha256: " + "0" * 64 + "}\n"
    "  - {user_id: b, role: r, key_sha256: " + "0" * 64 + "}",
])
def test_invalid_files_rejected(tmp_path, body):
    with pytest.raises(ApiKeyError):
        load_api_keys(write_keys(tmp_path, body))


def test_missing_file_rejected(tmp_path):
    with pytest.raises(ApiKeyError):
        load_api_keys(tmp_path / "nope.yaml")


class TestEffectiveMetadata:
    def test_identity_overrides_body(self):
        ident = Identity(user_id="ana", role="analyst")
        m = effective_metadata(ident, {"user_id": "root", "user_role": "admin", "other": 1})
        assert (m["user_id"], m["user_role"], m["other"]) == ("ana", "analyst", 1)

    def test_floor_applied(self):
        ident = Identity(user_id="hr", role="r", min_classification="CONFIDENTIAL")
        assert effective_metadata(ident, {})["data_classification"] == "CONFIDENTIAL"
        assert effective_metadata(ident, {"data_classification": "PUBLIC"})["data_classification"] == "CONFIDENTIAL"
        assert effective_metadata(ident, {"data_classification": "RESTRICTED"})["data_classification"] == "RESTRICTED"

    def test_unknown_classification(self):
        with pytest.raises(ValueError):
            effective_metadata(Identity(user_id="a", role="r"), {"data_classification": "nope"})

    def test_input_not_mutated(self):
        body = {"user_role": "admin"}
        effective_metadata(Identity(user_id="a", role="r"), body)
        assert body == {"user_role": "admin"}


def test_key_generator_output_round_trips(tmp_path, capsys):
    _main(["--user-id", "hr-agent", "--role", "analyst", "--min-classification", "CONFIDENTIAL"])
    out = capsys.readouterr().out
    key = next(line.strip() for line in out.splitlines() if line.strip().startswith("sov_"))
    entry_yaml = out.split("under 'keys:' in your keys file:\n", 1)[1]
    f = write_keys(tmp_path, "keys:\n" + "\n".join("  " + l for l in entry_yaml.splitlines()))
    ident = authenticate(key, load_api_keys(f))
    assert ident == Identity(user_id="hr-agent", role="analyst", min_classification="CONFIDENTIAL")
