"""
Load SovAgent policies from YAML files.
"""

from pathlib import Path
from typing import Dict, Union

import yaml

from sovagent.core.policy.schema import Policy


class PolicyLoadError(ValueError):
    """A policy file could not be read or failed validation."""


def load_policy_file(path: Union[str, Path]) -> Policy:
    """Read and validate one policy YAML file."""
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise PolicyLoadError(f"{path}: {e}") from e

    if not isinstance(raw, dict):
        raise PolicyLoadError(f"{path}: expected a mapping at the top level")

    try:
        return Policy.model_validate(raw)
    except ValueError as e:
        raise PolicyLoadError(f"{path}: {e}") from e


def load_policies(path: Union[str, Path]) -> Dict[str, Policy]:
    """
    Load a policy file, or every *.yaml / *.yml file in a directory.

    Returns a dict of policy id (the file name without extension) to Policy.
    """
    path = Path(path)
    if path.is_file():
        return {path.stem: load_policy_file(path)}
    if path.is_dir():
        files = sorted(list(path.glob("*.yaml")) + list(path.glob("*.yml")))
        return {f.stem: load_policy_file(f) for f in files}
    raise PolicyLoadError(f"{path}: no such file or directory")
