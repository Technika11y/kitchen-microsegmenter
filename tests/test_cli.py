"""CLI-level checks: --sarif really emits SARIF, exit codes mean what they say (0 clean,
1 findings, 2 unreadable input or misuse)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)
ENV = dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src"))


def run(*args):
    return subprocess.run([sys.executable, "-m", "microseg.cli", *args], capture_output=True, text=True, env=ENV)


def tmp(content):
    fh = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    fh.write(content if isinstance(content, str) else json.dumps(content))
    fh.close()
    return fh.name


class CliContract(unittest.TestCase):
    def test_sarif_flag_emits_sarif(self):
        r = run("lint", os.path.join(HERE, "..", "examples", "kitchen.json"), "--sarif")
        s = json.loads(r.stdout)
        self.assertEqual(s["version"], "2.1.0")
        self.assertEqual(r.returncode, 1 if s["runs"][0]["results"] and any(
            x["level"] == "error" for x in s["runs"][0]["results"]) else 0)

    def test_bad_input_is_exit_2(self):
        for content in ("{oops", "[1, 2]"):
            with self.subTest(content=content):
                path = tmp(content)
                try:
                    r = run("lint", path)
                finally:
                    os.unlink(path)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)

    def test_missing_file_is_exit_2(self):
        r = run("lint", os.path.join(HERE, "no-such-file.json"))
        self.assertEqual(r.returncode, 2)

    def test_sarif_with_generate_is_a_usage_error(self):
        r = run("generate", os.path.join(HERE, "..", "examples", "kitchen.json"), "--sarif")
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("accept", r.stdout)


if __name__ == "__main__":
    unittest.main()
