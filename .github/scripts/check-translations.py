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

"""Check Android string translation coverage across every module regardless of module layout.

Android Lint's MissingTranslation check compares a string only against locales that already have
a values-<locale> directory in the declaring module. This script reads the repository's supported
locales from app/src/main/res/xml/locales_config.xml and audits every module's src/main/res
directory against the full locale list.

By default it reports a summary and exits 0 so lagging locales do not block unrelated PRs,
matching the lint warning policy in CI. Pass --strict to exit 1 when any translation is missing.
"""

from __future__ import annotations

import argparse
import os
import sys
import xml.etree.ElementTree as ET

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
TOOLS_NS = "{http://schemas.android.com/tools}"
SKIPPED_DIRECTORIES = {".git", ".gradle", ".idea", ".kotlin", ".cxx", "build", "samples", "node_modules", "__pycache__"}


def bcp47_to_values_dir(tag: str) -> str:
    parts = tag.split("-")
    if len(parts) == 1:
        return f"values-{parts[0]}"
    if len(parts) == 2 and len(parts[1]) == 2:
        return f"values-{parts[0]}-r{parts[1]}"
    return "values-b+" + "+".join(parts)


def load_configured_locales(repo_root: str) -> list[str]:
    config_path = os.path.join(repo_root, "app", "src", "main", "res", "xml", "locales_config.xml")
    if not os.path.isfile(config_path):
        raise FileNotFoundError(f"missing locale config: {config_path}")
    root = ET.parse(config_path).getroot()
    locales: list[str] = []
    for elem in root.findall("locale"):
        name = elem.attrib.get(f"{ANDROID_NS}name", "").strip()
        if not name or name == "en":
            continue
        locales.append(bcp47_to_values_dir(name))
    return locales


def is_submodule_root(directory: str, repo_root: str) -> bool:
    return directory != repo_root and os.path.exists(os.path.join(directory, ".git"))


def iter_res_dirs(repo_root: str) -> list[str]:
    results: list[str] = []
    for current, subdirectories, _ in os.walk(repo_root):
        if is_submodule_root(current, repo_root):
            subdirectories[:] = []
            continue
        subdirectories[:] = sorted(
            name for name in subdirectories if name not in SKIPPED_DIRECTORIES
        )
        candidate = os.path.join(current, "src", "main", "res")
        if os.path.isdir(candidate):
            results.append(candidate)
    return sorted(set(results))


def _ignores_missing_translation(elem: ET.Element) -> bool:
    ignored = elem.attrib.get(f"{TOOLS_NS}ignore", "")
    tokens = {part.strip() for part in ignored.split(",") if part.strip()}
    return "MissingTranslation" in tokens


def collect_string_names(values_dir: str, include_untranslatable: bool = False) -> set[str]:
    names: set[str] = set()
    if not os.path.isdir(values_dir):
        return names
    for filename in sorted(os.listdir(values_dir)):
        if not filename.endswith(".xml"):
            continue
        root = ET.parse(os.path.join(values_dir, filename)).getroot()
        if root.tag != "resources":
            continue
        for elem in root.findall("string"):
            name = elem.attrib.get("name", "").strip()
            if not name:
                continue
            if not include_untranslatable:
                if elem.attrib.get("translatable", "true").strip().lower() == "false":
                    continue
                if _ignores_missing_translation(elem):
                    continue
            names.add(name)
    return names


def audit_translations(repo_root: str) -> tuple[list[str], int, dict[str, dict[str, list[str]]]]:
    locales = load_configured_locales(repo_root)
    total_strings = 0
    missing_by_module: dict[str, dict[str, list[str]]] = {}
    for res_dir in iter_res_dirs(repo_root):
        base_strings = collect_string_names(os.path.join(res_dir, "values"))
        if not base_strings:
            continue
        total_strings += len(base_strings)
        rel_res = os.path.relpath(res_dir, repo_root).replace(os.sep, "/")
        module_missing: dict[str, list[str]] = {}
        for locale_dir in locales:
            translated = collect_string_names(
                os.path.join(res_dir, locale_dir),
                include_untranslatable=True,
            )
            missing = sorted(base_strings - translated)
            if missing:
                module_missing[locale_dir] = missing
        if module_missing:
            missing_by_module[rel_res] = module_missing
    return locales, total_strings, missing_by_module


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    default_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    parser.add_argument("--repo-root", default=default_root)
    parser.add_argument("--strict", action="store_true", help="exit 1 if any translation is missing")
    parser.add_argument("--verbose", action="store_true", help="list every missing string key")
    args = parser.parse_args(argv)

    repo_root = os.path.abspath(args.repo_root)
    try:
        locales, total_strings, missing_by_module = audit_translations(repo_root)
    except (OSError, ET.ParseError) as error:
        print(f"translation check error: {error}", file=sys.stderr)
        return 2

    missing_entries = sum(
        len(keys) for per_locale in missing_by_module.values() for keys in per_locale.values()
    )
    if args.verbose or (args.strict and missing_entries):
        stream = sys.stderr if args.strict else sys.stdout
        for rel_res, per_locale in sorted(missing_by_module.items()):
            for locale_dir, keys in sorted(per_locale.items()):
                print(
                    f"{rel_res}/{locale_dir}: missing {len(keys)} string(s): {', '.join(keys)}",
                    file=stream,
                )

    if args.strict and missing_entries:
        return 1

    print(
        f"Translation coverage audited: {total_strings} base strings across {len(locales)} configured locales; "
        f"{missing_entries} missing entry(s) in {len(missing_by_module)} module(s)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
