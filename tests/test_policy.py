import tempfile
import unittest
from pathlib import Path

import yaml

from agentbox.errors import PolicyError
from agentbox.policy import (
    DEFAULT_MAX_SECONDS,
    DEFAULT_MAX_TOOL_CALLS,
    load_policy,
    parse_policy,
)

SPEC_POLICY = """
tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [ls, cat, grep, python3]
  require_approval: [shell]          # these tools wait for a human
budget:
  max_tool_calls: 20
  max_seconds: 120
"""


class ParsePolicyTest(unittest.TestCase):
    def test_spec_example(self):
        p = parse_policy(yaml.safe_load(SPEC_POLICY))
        self.assertEqual(p.allowed_tools, ("read_file", "write_file", "shell"))
        self.assertEqual(p.allowed_commands, ("ls", "cat", "grep", "python3"))
        self.assertEqual(p.require_approval, ("shell",))
        self.assertEqual(p.max_tool_calls, 20)
        self.assertEqual(p.max_seconds, 120.0)
        # python3 can run anything inside the sandbox, so the policy is flagged.
        self.assertEqual(len(p.warnings), 1)
        self.assertIn("'python3'", p.warnings[0])

    def test_empty_policy_fails_closed(self):
        p = parse_policy(None)
        self.assertEqual(p.allowed_tools, ())
        self.assertEqual(p.allowed_commands, ())
        self.assertEqual(p.max_tool_calls, DEFAULT_MAX_TOOL_CALLS)
        self.assertEqual(p.max_seconds, DEFAULT_MAX_SECONDS)
        self.assertTrue(any("all tools are blocked" in w for w in p.warnings))

    def test_shell_without_commands_warns(self):
        p = parse_policy({"tools": {"allowed": ["shell"]}, "budget": {}})
        self.assertEqual(p.allowed_commands, ())
        self.assertTrue(any("every shell command will be blocked" in w for w in p.warnings))

    def test_unknown_fields_warn(self):
        p = parse_policy(
            {
                "tools": {"allowed": [], "network": False},
                "budget": {"max_tool_calls": 1, "max_seconds": 1, "max_tokens": 5},
                "owner": "me",
            }
        )
        self.assertIn("unknown policy field owner ignored", p.warnings)
        self.assertIn("unknown policy field tools.network ignored", p.warnings)
        self.assertIn("unknown policy field budget.max_tokens ignored", p.warnings)

    def test_unknown_tool_warns(self):
        p = parse_policy({"tools": {"allowed": ["delete_everything"]}})
        self.assertTrue(any("unknown tool 'delete_everything'" in w for w in p.warnings))

    def test_odd_command_names_are_dropped_with_a_warning(self):
        p = parse_policy({"tools": {"allowed": ["shell"], "shell": {
            "allowed_commands": ["ls", "/bin/ls", "[", "ls -la", "ls;rm", "../ls", "cat"]
        }}})
        self.assertEqual(p.allowed_commands, ("ls", "cat"))
        for bad in ("/bin/ls", "[", "ls -la", "ls;rm", "../ls"):
            self.assertTrue(any(repr(bad) in w and "ignored" in w for w in p.warnings), bad)

    def test_invalid_policies(self):
        cases = [
            [],
            "text",
            {"tools": []},
            {"tools": {"allowed": "shell"}},
            {"tools": {"allowed": [1]}},
            {"tools": {"shell": {"allowed_commands": [True]}}},
            {"tools": {"shell": []}},
            {"budget": {"max_tool_calls": -1}},
            {"budget": {"max_tool_calls": 1.5}},
            {"budget": {"max_tool_calls": True}},
            {"budget": {"max_tool_calls": "20"}},
            {"budget": {"max_seconds": 0}},
            {"budget": {"max_seconds": -5}},
            {"budget": {"max_seconds": float("inf")}},
            {"budget": {"max_seconds": float("nan")}},
            {"budget": {"max_seconds": "120"}},
            {"budget": {"max_seconds": 86401}},
            {"budget": {"max_seconds": 1e20}},
            {"budget": {"max_seconds": 10**12}},
        ]
        for data in cases:
            with self.subTest(data=data):
                with self.assertRaises(PolicyError):
                    parse_policy(data)

    def test_commands_that_run_anything_warn(self):
        p = parse_policy({"tools": {"allowed": ["shell"], "shell": {"allowed_commands": ["ls", "python3", "find"]}}})
        warned = [w for w in p.warnings if "can run other programs" in w]
        self.assertEqual(len(warned), 2)
        self.assertTrue(any("'python3'" in w for w in warned))

    def test_wrapper_commands_warn_too(self):
        """Commands whose arguments name another program make the allowlist meaningless."""
        wrappers = ["env", "xargs", "chroot", "chrt", "flock", "ionice", "nsenter", "prlimit", "run-parts",
                    "script", "setarch", "setpriv", "start-stop-daemon", "taskset", "unshare"]
        p = parse_policy({"tools": {"allowed": ["shell"], "shell": {"allowed_commands": wrappers}}})
        for name in wrappers:
            self.assertTrue(any(f"'{name}'" in w and "can run other programs" in w for w in p.warnings), name)

    def test_duplicates_removed(self):
        p = parse_policy({"tools": {"allowed": ["shell", "shell"]}})
        self.assertEqual(p.allowed_tools, ("shell",))


class LoadPolicyTest(unittest.TestCase):
    def write(self, text: str) -> Path:
        p = Path(tempfile.mkdtemp()) / "policy.yaml"
        p.write_text(text, encoding="utf-8")
        return p

    def test_yaml_yes_true_false_are_command_names(self):
        p = load_policy(self.write(
            "tools:\n  allowed: [shell]\n"
            "  shell:\n    allowed_commands: [ls, true, false, yes, no, on, off, Yes, TRUE]\n"
        ))
        self.assertEqual(
            p.allowed_commands, ("ls", "true", "false", "yes", "no", "on", "off", "Yes", "TRUE")
        )
        with self.assertRaises(PolicyError):  # still no boolean anywhere it would count
            load_policy(self.write("budget:\n  max_tool_calls: true\n"))

    def test_a_key_given_twice_is_an_error(self):
        looks_strict = (
            "tools:\n  allowed: [shell]\n  shell:\n    allowed_commands: [ls]\n"
            "budget:\n  max_tool_calls: 1\n"
        )
        for extra in ("tools:\n  allowed: [shell, write_file]\n",  # top level
                      "  max_tool_calls: 9999\n",                  # nested
                      ):
            with self.subTest(extra=extra), self.assertRaisesRegex(PolicyError, "given twice"):
                load_policy(self.write(looks_strict + extra))
        merged = load_policy(self.write(
            "defaults: &d {max_tool_calls: 5, max_seconds: 9}\nbudget:\n  <<: *d\n  max_tool_calls: 3\n"
        ))
        self.assertEqual((merged.max_tool_calls, merged.max_seconds), (3, 9))  # merges still work

    def test_huge_time_budgets_are_rejected_before_any_timeout(self):
        for text in ("1.0e+20", "1000000000000", "86400.5"):
            with self.subTest(text=text), self.assertRaisesRegex(PolicyError, "at most 86400"):
                load_policy(self.write(f"budget:\n  max_seconds: {text}\n"))
        self.assertEqual(load_policy(self.write("budget:\n  max_seconds: 86400\n")).max_seconds,
                         86400)

    def test_load_spec_example(self):
        self.assertEqual(load_policy(self.write(SPEC_POLICY)).max_tool_calls, 20)

    def test_json_is_valid_yaml(self):
        p = load_policy(self.write('{"tools": {"allowed": ["read_file"]}}'))
        self.assertEqual(p.allowed_tools, ("read_file",))

    def test_unsafe_yaml_tags_are_rejected(self):
        # safe_load refuses to construct Python objects.
        with self.assertRaises(PolicyError):
            load_policy(self.write("tools: !!python/object/apply:os.system ['id']\n"))

    def test_bad_yaml(self):
        with self.assertRaises(PolicyError):
            load_policy(self.write("tools: [unclosed\n"))

    def test_pyyaml_constructor_bugs_are_policy_errors(self):
        # Found by tests/fuzz.py: PyYAML 6.0.1 raises AttributeError (not a
        # YAMLError) for an explicit !!timestamp that does not look like a date.
        for text in ("x: !!timestamp hello\n", "x: !!timestamp 2001-01-01abc\n",
                     "x: !!timestamp 2001-13-45\n", "x: !!int 9" + "9" * 5000 + "\n"):
            with self.subTest(text=text[:40]):
                with self.assertRaises(PolicyError):
                    load_policy(self.write(text))

    def test_missing_file(self):
        with self.assertRaisesRegex(PolicyError, "cannot read"):
            load_policy("/nonexistent/policy.yaml")


if __name__ == "__main__":
    unittest.main()
