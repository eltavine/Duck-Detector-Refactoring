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

"""Self-test for check-translations.py using synthetic multi-module resource trees."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest

CHECKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check-translations.py")

LOCALES_CONFIG = """<?xml version="1.0" encoding="utf-8"?>
<locale-config xmlns:android="http://schemas.android.com/apk/res/android">
    <locale android:name="en" />
    <locale android:name="zh-CN" />
    <locale android:name="ja" />
</locale-config>
"""


class TranslationCheckerTest(unittest.TestCase):
    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.root = self._directory.name
        self.write_file("app/src/main/res/xml/locales_config.xml", LOCALES_CONFIG)

    def tearDown(self) -> None:
        self._directory.cleanup()

    def write_file(self, relative_path: str, content: str) -> None:
        path = os.path.join(self.root, relative_path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)

    def run_checker(self, *extra_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, CHECKER, "--repo-root", self.root, *extra_args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_detects_missing_locale_even_when_module_lacks_locale_folder(self) -> None:
        self.write_file(
            "feature/alpha/ui/src/main/res/values/strings.xml",
            '<resources><string name="alpha_label">Alpha</string></resources>\n',
        )
        self.write_file(
            "feature/alpha/ui/src/main/res/values-zh-rCN/strings.xml",
            '<resources><string name="alpha_label">测试</string></resources>\n',
        )

        advisory = self.run_checker()
        self.assertEqual(advisory.returncode, 0, advisory.stderr)
        self.assertIn("1 missing entry(s) in 1 module(s)", advisory.stdout)

        strict = self.run_checker("--strict")
        self.assertEqual(strict.returncode, 1)
        self.assertIn("feature/alpha/ui/src/main/res/values-ja: missing 1 string(s): alpha_label", strict.stderr)

    def test_respects_translatable_false_and_tools_ignore(self) -> None:
        self.write_file(
            "feature/beta/ui/src/main/res/values/strings.xml",
            """<resources xmlns:tools="http://schemas.android.com/tools">
    <string name="brand" translatable="false">Duck</string>
    <string name="opt_out" tools:ignore="MissingTranslation">Opt out</string>
    <string name="real_key">Hello</string>
</resources>
""",
        )
        self.write_file(
            "feature/beta/ui/src/main/res/values-zh-rCN/strings.xml",
            '<resources><string name="real_key">你好</string></resources>\n',
        )
        self.write_file(
            "feature/beta/ui/src/main/res/values-ja/strings.xml",
            '<resources><string name="real_key">こんにちは</string></resources>\n',
        )

        result = self.run_checker("--strict")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 missing entry(s)", result.stdout)

    def test_ignores_submodules_and_samples(self) -> None:
        self.write_file(
            "uihelper/src/main/res/values/strings.xml",
            '<resources><string name="sub_key">Sub</string></resources>\n',
        )
        self.write_file("uihelper/.git", "gitdir: ../.git/modules/uihelper\n")
        self.write_file(
            "samples/sdk-consumer/src/main/res/values/strings.xml",
            '<resources><string name="sample_key">Sample</string></resources>\n',
        )

        result = self.run_checker("--strict")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 base strings", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
