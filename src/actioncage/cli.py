"""Command-line interface for ActionCage."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

from .engine import PolicyError, evaluate, load_policy


EXIT_CODES = {"allow": 0, "review": 3, "deny": 4}


def _reject_json_constant(value: str) -> None:
    raise PolicyError(f"non-standard JSON constant is not allowed: {value}")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _read_call(path: str) -> dict[str, Any]:
    raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    value = json.loads(
        raw,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_unique_json_object,
    )
    if not isinstance(value, dict):
        raise PolicyError("tool call JSON must be an object")
    return value


def _append_audit(path: str, result: dict[str, Any]) -> None:
    record = {"evaluated_at": datetime.now(timezone.utc).isoformat(), **result}
    with Path(path).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="actioncage", description="Evaluate an agent tool call before execution."
    )
    parser.add_argument("--version", action="version", version="actioncage 0.1.0")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="evaluate a JSON tool call")
    check.add_argument("call", help="path to call JSON, or - for stdin")
    check.add_argument("--policy", required=True, help="TOML policy path")
    check.add_argument("--audit-log", help="append the decision as JSONL")
    check.add_argument("--compact", action="store_true")
    validate = sub.add_parser("validate", help="validate a TOML policy without evaluating a tool call")
    validate.add_argument("--policy", required=True, help="TOML policy path")
    validate.add_argument("--compact", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        policy = load_policy(args.policy)
        if args.command == "validate":
            summary = {
                "valid": True,
                "policy_version": str(policy.get("policy", {}).get("version", "unversioned")),
                "default_decision": policy.get("defaults", {}).get("decision", "review"),
                "rule_count": len(policy.get("rules", [])),
            }
            print(json.dumps(summary, indent=None if args.compact else 2, sort_keys=True))
            return 0
        decision = evaluate(policy, _read_call(args.call))
        output = decision.to_dict()
        if args.audit_log:
            _append_audit(args.audit_log, output)
        print(json.dumps(output, indent=None if args.compact else 2, sort_keys=True))
        return EXIT_CODES[decision.decision]
    except (OSError, json.JSONDecodeError, PolicyError) as exc:
        print(json.dumps({"error": str(exc), "decision": "error"}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

