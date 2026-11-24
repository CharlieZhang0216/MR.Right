#!/usr/bin/env python3
"""Exercise generator safety with synthetic files; never read live targets."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("gen_evals.py")


class GeneratorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="mrr-eval-generator-test-"))
        (self.root / "scripts").mkdir()
        (self.root / "evals").mkdir()
        self.script = self.root / "scripts/gen_evals.py"
        shutil.copyfile(SCRIPT, self.script)
        self.target = self.root / "synthetic-target"
        self.target.mkdir()
        (self.target / "ANSWERS.md").write_text(
            '# Synthetic\n\n## V1: Title with "quotes"\n**类型:** IDOR\n**位置:** `GET /api/orders/:id`\n', encoding="utf-8")
        (self.target / "README.md").write_text(
            '| `synthetic-user` | `synthetic:password` | owner "synthetic" |\n', encoding="utf-8")

    def run_generator(self, name="synthetic", port="8080", *extra):
        return subprocess.run([sys.executable, "-B", str(self.script), str(self.target), name, port, *extra],
                              cwd=self.root, capture_output=True, text=True)

    def test_invalid_identifiers_and_ports_create_nothing(self):
        for name, port in [("../outside", "8080"), ("UPPER", "8080"), ("bad-", "8080"),
                           ("a" * 64, "8080"), ("ok", "0"), ("ok", "65536"), ("ok", "abc")]:
            with self.subTest(name=name, port=port):
                self.assertNotEqual(self.run_generator(name, port).returncode, 0)
                self.assertEqual(list((self.root / "evals").iterdir()), [])

    def test_existing_output_is_preserved(self):
        out = self.root / "evals/synthetic.yaml"
        out.write_bytes(b"existing-owner-content")
        self.assertNotEqual(self.run_generator().returncode, 0)
        self.assertEqual(out.read_bytes(), b"existing-owner-content")

    def test_symlink_is_not_followed(self):
        original = self.root / "original"
        original.write_bytes(b"original")
        (self.root / "evals/synthetic.yaml").symlink_to(original)
        self.assertNotEqual(self.run_generator().returncode, 0)
        self.assertEqual(original.read_bytes(), b"original")

    def test_valid_output_is_private_and_escaped(self):
        result = self.run_generator("synthetic", "8080", "business-logic")
        self.assertEqual(result.returncode, 0, result.stderr)
        out = self.root / "evals/synthetic.yaml"
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        text = out.read_text(encoding="utf-8")
        title = next(line.split(": ", 1)[1] for line in text.splitlines() if line.startswith("    title:"))
        self.assertEqual(json.loads(title), 'Title with "quotes"')
        account = next(line[4:] for line in text.splitlines() if line.startswith('  - {'))
        self.assertEqual(json.loads(account)["role"], 'owner "synthetic"')
        self.assertIn("base: http://synthetic:8080", text)

    def test_invalid_type_and_empty_answers_fail(self):
        self.assertNotEqual(self.run_generator("synthetic", "8080", "bad: type").returncode, 0)
        (self.target / "ANSWERS.md").write_text("# No vulnerabilities\n", encoding="utf-8")
        self.assertNotEqual(self.run_generator().returncode, 0)
        self.assertEqual(list((self.root / "evals").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
