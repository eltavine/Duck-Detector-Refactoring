#!/usr/bin/env python3
# Copyright (C) 2026 Duck Apps Contributor
# If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Self-test for check-copy-placeholders.py using synthetic resource trees."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest

CHECKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check-copy-placeholders.py")
CATALOG = "feature/demo/ui/src/main/kotlin/demo/DemoCopyCatalog.kt"
VALUES = "feature/demo/ui/src/main/res/values/strings.xml"
ZH_VALUES = "feature/demo/ui/src/main/res/values-zh-rCN/strings.xml"
CATALOG_BODY = """\
val catalog = AndroidCopyCatalog.from(keys) { key ->
    when (key) {
        Key.TITLE -> CopyEntry.Text(R.string.demo_copy_title)
        Key.COUNT -> CopyEntry.Plural(R.plurals.demo_copy_count)
    }
}
"""


class CopyPlaceholderCheckerTest(unittest.TestCase):
    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.root = self._directory.name
        self.write(CATALOG, CATALOG_BODY)

    def tearDown(self) -> None:
        self._directory.cleanup()

    def write(self, relative_path: str, content: str) -> None:
        path = os.path.join(self.root, relative_path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)

    def write_values(self, relative_path: str = VALUES, string_text: str = "Hello %1$s",
                     plural_text: str = "%1$s item", string_attributes: str = "") -> None:
        self.write(relative_path, (
            '<resources>\n'
            f'    <string name="demo_copy_title"{string_attributes}>{string_text}</string>\n'
            '    <plurals name="demo_copy_count">\n'
            f'        <item quantity="one">{plural_text}</item>\n'
            f'        <item quantity="other">{plural_text}</item>\n'
            '    </plurals>\n'
            '</resources>\n'
        ))

    def run_checker(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, CHECKER, "--repo-root", self.root],
            capture_output=True, text=True, check=False,
        )

    def assert_accepted(self) -> None:
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)

    def assert_rejected(self, *expected: str) -> None:
        result = self.run_checker()
        self.assertEqual(result.returncode, 1, result.stdout)
        for text in expected:
            self.assertIn(text, result.stderr)

    def test_accepts_string_conversions_for_string_and_plural_bindings(self) -> None:
        self.write_values(string_text="Hello %1$s; 100%% ready\\n%n", plural_text="%1$s item, %2$s total")
        self.assert_accepted()

    def test_rejects_unpositioned_and_positioned_integer_conversions(self) -> None:
        self.write_values(string_text="%d hello", plural_text="%1$d item")
        self.assert_rejected(
            f"{VALUES}: demo_copy_title: typed-copy string uses non-string format conversion: %d",
            f"{VALUES}: demo_copy_count: typed-copy plurals uses non-string format conversion: %1$d",
        )

    def test_rejects_other_non_string_conversions_even_with_flags_or_width(self) -> None:
        self.write_values(string_text="%1$02d points", plural_text="%1$.2f float")
        self.assert_rejected(
            f"{VALUES}: demo_copy_title: typed-copy string uses non-string format conversion: %1$02d",
            f"{VALUES}: demo_copy_count: typed-copy plurals uses non-string format conversion: %1$.2f",
        )

    def test_checks_translated_value_resources_too(self) -> None:
        self.write_values()
        self.write_values(ZH_VALUES, string_text="你好 %1$s", plural_text="%1$d 项")
        self.assert_rejected(
            f"{ZH_VALUES}: demo_copy_count: typed-copy plurals uses non-string format conversion: %1$d"
        )

    def test_ignores_ordinary_resources_not_bound_to_typed_copy(self) -> None:
        self.write_values()
        self.write("app/src/main/res/values/strings.xml",
                   '<resources><string name="download_progress">%1$d / %2$d</string></resources>\n')
        self.write("feature/demo/ui/src/main/kotlin/demo/OrdinaryScreen.kt",
                   "val title = stringResource(R.string.download_progress)\n")
        self.assert_accepted()

    def test_skips_resources_declaring_no_format_expansion(self) -> None:
        self.write_values(
            string_text="90% A-slower samples, exactly 100% literal",
            string_attributes=' formatted="false"',
        )
        self.assert_accepted()

    def test_ignores_production_resources_bound_only_from_test_code(self) -> None:
        self.write_values()
        self.write("feature/demo/ui/src/test/kotlin/demo/DemoCopyTest.kt",
                   "val c = CopyEntry.Text(R.string.ordinary_demo)\n")
        self.write("feature/demo/ui/src/main/res/values/extra.xml",
                   '<resources><string name="ordinary_demo">%1$d</string></resources>\n')
        self.assert_accepted()

    def test_follows_bindings_through_catalog_helper_functions(self) -> None:
        self.write_values()
        self.write(CATALOG, CATALOG_BODY + "\nfun text(value: Int) = CopyEntry.Text(value)\n"
                   "val helper = text(R.string.demo_copy_helper)\n")
        self.write("feature/demo/ui/src/main/res/values/extra.xml",
                   '<resources><string name="demo_copy_helper">%1$d helper</string></resources>\n')
        self.assert_rejected(
            "feature/demo/ui/src/main/res/values/extra.xml: demo_copy_helper: "
            "typed-copy string uses non-string format conversion: %1$d"
        )


if __name__ == "__main__":
    unittest.main()
