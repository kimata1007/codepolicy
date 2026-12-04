"""Validate the published System Model schema and its acceptance examples."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "system-model-0.1.schema.json"
EXAMPLES = (
    ROOT / "schemas" / "examples" / "go.json",
    ROOT / "schemas" / "examples" / "typescript.json",
)


class SystemModelSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(cls.schema)
        cls.validator = Draft202012Validator(cls.schema)

    def load_example(self, path: Path) -> dict:
        return json.loads(path.read_text(encoding="utf-8"))

    def test_go_and_typescript_examples_match_schema(self) -> None:
        for path in EXAMPLES:
            with self.subTest(example=path.name):
                self.assertEqual([], list(self.validator.iter_errors(self.load_example(path))))

    def test_rejects_unsupported_schema_version(self) -> None:
        model = self.load_example(EXAMPLES[0])
        model["metadata"]["schema_version"] = "0.2"
        self.assertTrue(list(self.validator.iter_errors(model)))

    def test_rejects_incomplete_coverage_without_reason(self) -> None:
        model = self.load_example(EXAMPLES[0])
        model["coverage"][-1].pop("reason")
        self.assertTrue(list(self.validator.iter_errors(model)))

    def test_rejects_absolute_source_paths(self) -> None:
        model = copy.deepcopy(self.load_example(EXAMPLES[0]))
        model["evidence"]["evidence:go:logging-call"]["location"]["path"] = "/private/source.go"
        self.assertTrue(list(self.validator.iter_errors(model)))

    def test_rejects_unknown_top_level_fields(self) -> None:
        model = self.load_example(EXAMPLES[0])
        model["private_source"] = "must not be serialized"
        self.assertTrue(list(self.validator.iter_errors(model)))


if __name__ == "__main__":
    unittest.main()
