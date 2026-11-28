import unittest

from actioncage.engine import PolicyError, evaluate, validate_policy


POLICY = {
    "policy": {"version": "test-v1"},
    "defaults": {"decision": "review"},
    "rules": [
        {"id": "deny-recursive-delete", "effect": "deny", "priority": 100,
         "tools": ["shell", "exec_*"],
         "argument_regex": {"command": r"(^|\s)(rm\s+-rf|Remove-Item\s+.*-Recurse)"},
         "reason": "destructive recursive deletion"},
        {"id": "allow-tests", "effect": "allow", "priority": 10,
         "tools": ["shell"], "argument_regex": {"command": r"^pytest(?:\s|$)"}},
    ],
}


class EngineTests(unittest.TestCase):
    def test_deny_dangerous_command(self):
        result = evaluate(POLICY, {"tool": "shell", "arguments": {"command": "rm -rf build"}})
        self.assertEqual(result.decision, "deny")
        self.assertEqual(result.rule_id, "deny-recursive-delete")

    def test_allow_known_test_command(self):
        result = evaluate(POLICY, {"tool": "shell", "arguments": {"command": "pytest -q"}})
        self.assertEqual(result.decision, "allow")

    def test_rejects_non_finite_and_non_json_call_values(self):
        for value in (float("nan"), float("inf"), object()):
            with self.subTest(value=type(value).__name__), self.assertRaisesRegex(
                PolicyError, "finite JSON-compatible"
            ):
                evaluate(POLICY, {"tool": "example", "arguments": {"value": value}})

    def test_unmatched_call_requires_review_and_hash_is_stable(self):
        call = {"tool": "http", "arguments": {"url": "https://example.com"}}
        one = evaluate(POLICY, call)
        two = evaluate(POLICY, {"arguments": call["arguments"], "tool": "http"})
        self.assertEqual(one.decision, "review")
        self.assertEqual(one.call_sha256, two.call_sha256)

    def test_deny_wins_priority_tie(self):
        policy = {"rules": [
            {"id": "a", "effect": "allow", "priority": 5, "tools": ["*"]},
            {"id": "d", "effect": "deny", "priority": 5, "tools": ["*"]},
        ]}
        self.assertEqual(evaluate(policy, {"tool": "x", "arguments": {}}).rule_id, "d")

    def test_duplicate_rule_ids_rejected(self):
        policy = {"rules": [{"id": "x", "effect": "allow"}, {"id": "x", "effect": "deny"}]}
        with self.assertRaisesRegex(PolicyError, "duplicate"):
            validate_policy(policy)

    def test_rejects_non_table_rule_without_internal_type_error(self):
        with self.assertRaisesRegex(PolicyError, "must be a table"):
            validate_policy({"rules": ["not-a-table"]})

    def test_rejects_non_integer_priority(self):
        with self.assertRaisesRegex(PolicyError, "priority must be an integer"):
            validate_policy({"rules": [{"id": "bad", "effect": "deny", "priority": "high"}]})

    def test_rejects_non_string_regex_pattern(self):
        with self.assertRaisesRegex(PolicyError, "patterns must be strings"):
            validate_policy({"rules": [{"id": "bad", "effect": "deny", "argument_regex": {"url": 42}}]})

    def test_rejects_non_table_defaults(self):
        with self.assertRaisesRegex(PolicyError, "defaults must be a table"):
            validate_policy({"defaults": "deny"})

    def test_rejects_non_table_policy_metadata(self):
        with self.assertRaisesRegex(PolicyError, "policy metadata must be a table"):
            validate_policy({"policy": "v1"})

    def test_rejects_non_string_policy_version(self):
        with self.assertRaisesRegex(PolicyError, "policy.version must be a non-empty string"):
            validate_policy({"policy": {"version": 1}})

    def test_rejects_unhashable_default_decision(self):
        with self.assertRaisesRegex(PolicyError, "invalid default decision"):
            validate_policy({"defaults": {"decision": []}})

    def test_rejects_non_string_rule_reason(self):
        with self.assertRaisesRegex(PolicyError, "reason must be a string"):
            validate_policy({"rules": [{"id": "bad", "effect": "deny", "reason": []}]})


class CliInputTests(unittest.TestCase):
    def test_rejects_non_standard_json_numbers(self):
        import tempfile
        from pathlib import Path
        from actioncage.cli import _read_call
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "call.json"
            path.write_text('{"tool":"shell","arguments":{"value":NaN}}', encoding="utf-8")
            with self.assertRaisesRegex(PolicyError, "non-standard JSON constant"):
                _read_call(str(path))

    def test_rejects_duplicate_json_object_keys(self):
        import tempfile
        from pathlib import Path
        from actioncage.cli import _read_call
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "call.json"
            path.write_text('{"tool":"shell","tool":"http","arguments":{}}', encoding="utf-8")
            with self.assertRaisesRegex(PolicyError, "duplicate JSON object key"):
                _read_call(str(path))


class PolicyValidationCliTests(unittest.TestCase):
    def test_validate_command_reports_policy_summary(self):
        import json
        import tempfile
        from pathlib import Path
        from io import StringIO
        from unittest.mock import patch
        from actioncage.cli import main

        policy_text = """[policy]
version = "release-7"

[defaults]
decision = "review"

[[rules]]
id = "deny-delete"
effect = "deny"
priority = 10
tools = ["shell"]
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.toml"
            path.write_text(policy_text, encoding="utf-8")
            output = StringIO()
            with patch("sys.stdout", output):
                self.assertEqual(main(["validate", "--policy", str(path), "--compact"]), 0)
        self.assertEqual(json.loads(output.getvalue()), {
            "valid": True,
            "policy_version": "release-7",
            "default_decision": "review",
            "rule_count": 1,
        })

    def test_validate_command_rejects_invalid_policy_with_error_exit(self):
        import json
        import tempfile
        from pathlib import Path
        from io import StringIO
        from unittest.mock import patch
        from actioncage.cli import main

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.toml"
            path.write_text("""[[rules]]
id = "bad"
effect = "maybe"
""", encoding="utf-8")
            errors = StringIO()
            with patch("sys.stderr", errors):
                self.assertEqual(main(["validate", "--policy", str(path)]), 2)
        self.assertEqual(json.loads(errors.getvalue())["decision"], "error")



    def test_validate_command_reports_malformed_toml_without_traceback(self):
        import json
        import tempfile
        from pathlib import Path
        from io import StringIO
        from unittest.mock import patch
        from actioncage.cli import main

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "broken.toml"
            path.write_text("[policy\\nversion = \"broken\"\\n", encoding="utf-8")
            errors = StringIO()
            with patch("sys.stderr", errors):
                self.assertEqual(main(["validate", "--policy", str(path)]), 2)
        payload = json.loads(errors.getvalue())
        self.assertEqual(payload["decision"], "error")
        self.assertIn("invalid TOML policy", payload["error"])

if __name__ == "__main__":
    unittest.main()
