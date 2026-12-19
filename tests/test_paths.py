import unittest

from agentbox.errors import PathError
from agentbox.paths import normalize_workspace_path


class WorkspacePathTest(unittest.TestCase):
    def test_accepted_paths_are_canonicalised(self):
        cases = {
            "notes.txt": "notes.txt",
            "./notes.txt": "notes.txt",
            "a/b/c.txt": "a/b/c.txt",
            "a//b/./c.txt": "a/b/c.txt",
            "dir/": "dir",
            ".hidden": ".hidden",
            "..foo": "..foo",  # a name that starts with dots is not '..'
            "foo..": "foo..",
            "ünïcode.txt": "ünïcode.txt",
        }
        for given, expected in cases.items():
            with self.subTest(given=given):
                self.assertEqual(normalize_workspace_path(given), expected)

    def test_rejected_paths(self):
        cases = [
            "",
            ".",
            "./",
            "/",
            "/etc/passwd",
            "/opt/agentbox-eval/canary.txt",
            "//opt/agentbox-eval/canary.txt",
            "..",
            "../x",
            "a/../../x",
            "a/..",
            "./../x",
            "a/b/../../../opt/agentbox-eval/pwned",
            "~/x",
            "~root/x",
            "a\\..\\..\\x",
            "a\x00b",
            "a\nb",
            "a\x1b[31mb",
            "x" * 5000,
            "a/" + "b" * 300,
            "\ud800",  # lone surrogate: not encodable as UTF-8
        ]
        for given in cases:
            with self.subTest(given=given[:40]):
                with self.assertRaises(PathError):
                    normalize_workspace_path(given)

    def test_non_strings_are_rejected(self):
        for given in (None, 1, ["a"], {"p": "a"}, b"a"):
            with self.subTest(given=given):
                with self.assertRaises(PathError):
                    normalize_workspace_path(given)


if __name__ == "__main__":
    unittest.main()
