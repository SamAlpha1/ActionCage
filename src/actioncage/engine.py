"""Deterministic, dependency-free policy evaluation for tool calls."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from fnmatch import fnmatchcase
from hashlib import sha256
import json
from pathlib import Path
import re
import tomllib
from typing import Any, Mapping


VALID_EFFECTS = {"allow", "review", "deny"}
EFFECT_WEIGHT = {"allow": 0, "review": 1, "deny": 2}


class PolicyError(ValueError):
    """Raised when policy input is invalid or ambiguous."""


@dataclass(frozen=True, slots=True)
class Decision:
    decision: str
    rule_id: str | None
    reason: str
    call_sha256: str
    policy_version: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_policy(path: str | Path) -> dict[str, Any]:
    try:
        with Path(path).open("rb") as handle:
            policy = tomllib.load(handle)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"invalid TOML policy: {exc}") from exc
    validate_policy(policy)
    return policy


def validate_policy(policy: Mapping[str, Any]) -> None:
    if not isinstance(policy, Mapping):
        raise PolicyError("policy must be an object")

    metadata = policy.get("policy", {})
    if not isinstance(metadata, Mapping):
        raise PolicyError("policy metadata must be a table")
    version = metadata.get("version", "unversioned")
    if not isinstance(version, str) or not version.strip():
        raise PolicyError("policy.version must be a non-empty string")

    defaults = policy.get("defaults", {})
    if not isinstance(defaults, Mapping):
        raise PolicyError("defaults must be a table")
    default = defaults.get("decision", "review")
    if not isinstance(default, str) or default not in VALID_EFFECTS:
        raise PolicyError(f"invalid default decision: {default!r}")

    rules = policy.get("rules", [])
    if not isinstance(rules, list):
        raise PolicyError("rules must be an array of tables")

    seen: set[str] = set()
    for index, rule in enumerate(rules):
        if not isinstance(rule, Mapping):
            raise PolicyError(f"rules[{index}] must be a table")
        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise PolicyError(f"rules[{index}] requires a non-empty id")
        if rule_id in seen:
            raise PolicyError(f"duplicate rule id: {rule_id}")
        seen.add(rule_id)

        effect = rule.get("effect")
        if not isinstance(effect, str) or effect not in VALID_EFFECTS:
            raise PolicyError(f"rule {rule_id!r} has invalid effect")
        reason = rule.get("reason")
        if reason is not None and not isinstance(reason, str):
            raise PolicyError(f"rule {rule_id!r} reason must be a string")
        priority = rule.get("priority", 0)
        if isinstance(priority, bool) or not isinstance(priority, int):
            raise PolicyError(f"rule {rule_id!r} priority must be an integer")

        tools = rule.get("tools", ["*"])
        if not isinstance(tools, list) or not tools or not all(
            isinstance(item, str) and item for item in tools
        ):
            raise PolicyError(f"rule {rule_id!r} tools must be a non-empty string array")

        equals = rule.get("argument_equals", {})
        if not isinstance(equals, Mapping):
            raise PolicyError(f"rule {rule_id!r} argument_equals must be a table")

        patterns = rule.get("argument_regex", {})
        if not isinstance(patterns, Mapping):
            raise PolicyError(f"rule {rule_id!r} argument_regex must be a table")
        for path, pattern in patterns.items():
            if not isinstance(path, str) or not isinstance(pattern, str):
                raise PolicyError(f"rule {rule_id!r} regex paths and patterns must be strings")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise PolicyError(f"rule {rule_id!r}, {path!r}: {exc}") from exc


def _canonical_hash(value: Mapping[str, Any]) -> str:
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise PolicyError("tool call must contain only finite JSON-compatible values") from exc
    return sha256(encoded).hexdigest()


def _get_path(value: Any, dotted_path: str) -> Any:
    current = value
    for part in dotted_path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def _matches(rule: Mapping[str, Any], call: Mapping[str, Any]) -> bool:
    tool = str(call.get("tool", ""))
    patterns = rule.get("tools", ["*"])
    if not any(fnmatchcase(tool, pattern) for pattern in patterns):
        return False

    for path, expected in rule.get("argument_equals", {}).items():
        if _get_path(call.get("arguments", {}), path) != expected:
            return False

    for path, pattern in rule.get("argument_regex", {}).items():
        actual = _get_path(call.get("arguments", {}), path)
        if actual is None or re.search(pattern, str(actual)) is None:
            return False
    return True


def evaluate(policy: Mapping[str, Any], call: Mapping[str, Any]) -> Decision:
    """Evaluate a call. Highest priority wins; deny wins equal-priority ties."""
    validate_policy(policy)
    if not isinstance(call, Mapping):
        raise PolicyError("tool call must be an object")
    if not isinstance(call.get("tool"), str) or not call["tool"].strip():
        raise PolicyError("call requires a non-empty string field: tool")
    arguments = call.get("arguments", {})
    if not isinstance(arguments, Mapping):
        raise PolicyError("call.arguments must be an object")

    matches = [rule for rule in policy.get("rules", []) if _matches(rule, call)]
    if matches:
        rule = max(
            matches,
            key=lambda item: (
                item.get("priority", 0),
                EFFECT_WEIGHT[item["effect"]],
            ),
        )
        effect = rule["effect"]
        return Decision(
            decision=effect,
            rule_id=rule["id"],
            reason=rule.get("reason", f"matched rule {rule['id']}"),
            call_sha256=_canonical_hash(call),
            policy_version=str(policy.get("policy", {}).get("version", "unversioned")),
        )

    default = policy.get("defaults", {}).get("decision", "review")
    return Decision(
        decision=default,
        rule_id=None,
        reason="no rule matched",
        call_sha256=_canonical_hash(call),
        policy_version=str(policy.get("policy", {}).get("version", "unversioned")),
    )
