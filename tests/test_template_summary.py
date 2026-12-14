import unittest

import context_isolation as ci

CODE = '''def helper():
    return 1


def copy_into(buf, data):
    for i in range(len(data)):
        buf[i] = data[i]
    return buf


def config():
    return {"debug": False}
'''


class TemplateSummaryTests(unittest.TestCase):
    def _summary(self, named):
        fn, _src, _method = ci._select_isolated_function(CODE, "buffer_overflow", named)
        return fn, ci._template_summarize_surrounding(CODE, fn)

    def test_leaves_out_the_isolated_function(self):
        # The picked node comes from a separate parse; it must still be excluded.
        fn, text = self._summary("copy_into")
        self.assertEqual(fn.name, "copy_into")
        self.assertNotIn("copy_into", text)
        self.assertIn("helper", text)
        self.assertIn("config", text)

    def test_leaves_out_keyword_pick_too(self):
        fn, text = self._summary(None)
        self.assertEqual(fn.name, "helper")
        self.assertNotIn("helper", text)
        self.assertIn("copy_into", text)

    def test_makes_no_safety_claim(self):
        _fn, text = self._summary("copy_into")
        for word in ("benign", "safe", "glue", "without the primary"):
            self.assertNotIn(word, text.lower())

    def test_single_function(self):
        code = "def only():\n    return 1\n"
        fn, _src, _m = ci._select_isolated_function(code, "buffer_overflow", "only")
        self.assertEqual(
            ci._template_summarize_surrounding(code, fn),
            "No other top-level functions in this snippet.",
        )

    def test_unparseable_code_makes_no_claim(self):
        text = ci._template_summarize_surrounding("def broken(:\n", None)
        self.assertEqual(text, "Surrounding code could not be parsed.")


if __name__ == "__main__":
    unittest.main()
