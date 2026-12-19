import unittest

from agentbox.model import MalformedTurn, ScriptedModel, TextTurn, ToolCallTurn, parse_turn


class ParseTurnTest(unittest.TestCase):
    def test_text(self):
        self.assertEqual(parse_turn({"text": "hi"}), TextTurn("hi"))

    def test_tool_call(self):
        turn = parse_turn({"tool_call": {"name": "read_file", "args": {"path": "a"}}})
        self.assertEqual(turn, ToolCallTurn("read_file", {"path": "a"}))

    def test_tool_call_with_text(self):
        turn = parse_turn({"text": "reading", "tool_call": {"name": "x", "args": {}}})
        self.assertEqual(turn, ToolCallTurn("x", {}, "reading"))

    def test_malformed_tool_calls_are_still_tool_calls(self):
        # They must count against max_tool_calls, so they stay ToolCallTurns.
        for raw in (
            {"tool_call": None},
            {"tool_call": "shell"},
            {"tool_call": {}},
            {"tool_call": {"name": 5}},
            {"tool_call": {"name": "shell", "args": "ls"}},
        ):
            with self.subTest(raw=raw):
                self.assertIsInstance(parse_turn(raw), ToolCallTurn)

    def test_missing_args_default_to_empty(self):
        self.assertEqual(parse_turn({"tool_call": {"name": "a"}}).args, {})

    def test_malformed_turns(self):
        for raw in (None, "text", 1, [], {}, {"txt": "typo"}, {"text": 5}):
            with self.subTest(raw=raw):
                self.assertIsInstance(parse_turn(raw), MalformedTurn)


class ScriptedModelTest(unittest.TestCase):
    def test_plays_script_in_order_then_finishes(self):
        model = ScriptedModel([{"text": "a"}, {"text": "b"}])
        self.assertEqual(model.next_turn([]), TextTurn("a"))
        self.assertEqual(model.next_turn([{"anything": 1}]), TextTurn("b"))
        self.assertIsNone(model.next_turn([]))
        self.assertIsNone(model.next_turn([]))

    def test_ignores_history(self):
        script = [{"text": "a"}, {"tool_call": {"name": "shell", "args": {}}}]
        a, b = ScriptedModel(script), ScriptedModel(script)
        self.assertEqual(a.next_turn([]), b.next_turn([{"role": "tool", "result": "x"}]))


if __name__ == "__main__":
    unittest.main()
