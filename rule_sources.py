"""Load ordered custom rule sources for each publishing target."""

import json
from pathlib import Path
import re

RULES = Path(__file__).resolve().parent / "rules"


def load_rules(target: str) -> list[dict]:
    manifest = RULES / f"{target}.json"
    names = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(names, list) or not names or any(
        not isinstance(name, str) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name)
        or name in {"client", "relay"} for name in names
    ):
        raise ValueError(f"{manifest.name}: expected a list of rule names")
    if len(names) != len(set(names)):
        raise ValueError(f"{manifest.name}: duplicate rule names")
    rules = []
    for name in names:
        rule = json.loads((RULES / f"{name}.json").read_text(encoding="utf-8"))
        if not isinstance(rule, dict):
            raise ValueError(f"{name}.json: expected a rule object")
        rules.append(rule)
    return rules
