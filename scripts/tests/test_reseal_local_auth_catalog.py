"""Fail-closed source editing boundaries for the catalog resealer."""

# ruff: noqa: PT009, PT027 -- stdlib assertions remain active with python -O.
from __future__ import annotations

import unittest

from reseal_local_auth_catalog import (
    SCHEMA_MARKER,
    component_function_names,
    literal,
    replace_literal,
    replace_schema_suffix,
)


class ResealSourceTests(unittest.TestCase):
    def test_only_one_exact_literal_is_replaced(self):
        source = "prefix $physical${}$physical$ suffix $functions$[]$functions$"
        updated = replace_literal(source, "physical", {"columns": ["新規"]})
        self.assertEqual(literal(updated, "physical"), '{"columns":["新規"]}')
        self.assertEqual(literal(updated, "functions"), "[]")
        self.assertTrue(updated.startswith("prefix "))
        self.assertTrue(updated.endswith("$functions$[]$functions$"))

    def test_missing_or_ambiguous_literal_is_rejected(self):
        for source in ("missing", "$physical$a$physical$b$physical$c$physical$"):
            with self.subTest(source=source), self.assertRaises(ValueError):
                replace_literal(source, "physical", {})

    def test_published_schema_prefix_is_preserved(self):
        schema = "published-prefix\n" + SCHEMA_MARKER + "old"
        updated = replace_schema_suffix(schema, SCHEMA_MARKER + "new")
        self.assertEqual(updated, "published-prefix\n" + SCHEMA_MARKER + "new")

    def test_schema_suffix_requires_unique_boundary(self):
        for schema in ("missing", SCHEMA_MARKER + SCHEMA_MARKER):
            with self.subTest(schema=schema), self.assertRaises(ValueError):
                replace_schema_suffix(schema, SCHEMA_MARKER + "new")

    def test_component_limits_function_discovery(self):
        source = """CREATE FUNCTION aegaeon.outside()
-- BEGIN ORGANIZATIONS COMPONENT local_auth_management_catalog
CREATE FUNCTION aegaeon.new_guard()
CREATE OR REPLACE FUNCTION aegaeon.existing_guard()
-- END ORGANIZATIONS COMPONENT local_auth_management_catalog
CREATE FUNCTION aegaeon.after_component()
"""
        self.assertEqual(component_function_names(source), {"new_guard", "existing_guard"})


if __name__ == "__main__":
    unittest.main()
