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

"""Reject typed-copy resources that format non-string conversion specifiers.

AndroidCopyResolver resolves every UiText.TextArg to a String before calling
Resources.getString or Resources.getQuantityString. A typed-copy string or
plural that still contains %d, %f or another non-string conversion therefore
crashes on the first render that supplies that argument.

The check follows production R.string/R.plurals references in Kotlin files
that construct CopyEntry.Text or CopyEntry.Plural. Ordinary UI resources read
through stringResource/resource APIs keep their existing argument types and
are outside this contract. Resources marked formatted="false" are skipped:
their percent signs are literal prose and their bindings supply no arguments.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from xml.etree import ElementTree

REFERENCE = re.compile(r"\bR\.(string|plurals)\.([A-Za-z_][A-Za-z0-9_]*)\b")
BINDING_MARKERS = ("CopyEntry.Text(", "CopyEntry.Plural(")
# Java Formatter conversion: %[argument$][flags][width][.precision]conversion.
CONVERSION = re.compile(r"%(?:(\d+)\$)?([-#+ 0,(<]*\d*(?:\.\d+)?)([a-zA-Z%])")
STRING_CONVERSIONS = {"s", "%", "n"}
SKIPPED_DIRECTORIES = {".git", ".gradle", ".idea", ".kotlin", "build", "node_modules"}


def read_text(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def typed_copy_resources(repo_root: str) -> tuple[set[str], set[str], int]:
    """Return the string/plural names bound by production typed-copy catalogs."""
    strings: set[str] = set()
    plurals: set[str] = set()
    catalogs = 0
    for directory, subdirectories, files in os.walk(repo_root):
        subdirectories[:] = sorted(name for name in subdirectories if name not in SKIPPED_DIRECTORIES)
        relative_directory = os.path.relpath(directory, repo_root).split(os.sep)
        if "main" not in relative_directory or "src" not in relative_directory:
            continue
        for name in sorted(files):
            if not name.endswith(".kt"):
                continue
            path = os.path.join(directory, name)
            source = read_text(path)
            if not any(marker in source for marker in BINDING_MARKERS):
                continue
            catalogs += 1
            for kind, resource_name in REFERENCE.findall(source):
                (strings if kind == "string" else plurals).add(resource_name)
    return strings, plurals, catalogs


def value_files(repo_root: str):
    for directory, subdirectories, files in os.walk(repo_root):
        subdirectories[:] = sorted(name for name in subdirectories if name not in SKIPPED_DIRECTORIES)
        if os.path.basename(os.path.dirname(directory)) != "res":
            continue
        if not os.path.basename(directory).startswith("values"):
            continue
        for name in sorted(files):
            if name.endswith(".xml"):
                yield os.path.join(directory, name)


def check(repo_root: str) -> tuple[list[str], int, int, int]:
    strings, plurals, catalogs = typed_copy_resources(repo_root)
    errors: list[str] = []
    checked = 0
    for path in value_files(repo_root):
        relative = os.path.relpath(path, repo_root).replace(os.sep, "/")
        try:
            document = ElementTree.parse(path).getroot()
        except (ElementTree.ParseError, OSError) as error:
            errors.append(f"{relative}: cannot parse resource XML: {error}")
            continue
        for element in document:
            kind = element.tag.rsplit("}", 1)[-1]
            if kind not in ("string", "plurals"):
                continue
            name = element.attrib.get("name", "")
            if (kind == "string" and name not in strings) or (kind == "plurals" and name not in plurals):
                continue
            if element.attrib.get("formatted") == "false":
                continue
            checked += 1
            bad = [
                match.group(0)
                for match in CONVERSION.finditer("".join(element.itertext()))
                if match.group(3) not in STRING_CONVERSIONS
            ]
            if bad:
                conversions = ", ".join(sorted(set(bad)))
                errors.append(
                    f"{relative}: {name}: typed-copy {kind} uses non-string format conversion: {conversions}"
                )
    return errors, checked, len(strings), len(plurals)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    default_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    parser.add_argument("--repo-root", default=default_root)
    arguments = parser.parse_args(argv)
    try:
        errors, checked, strings, plurals = check(os.path.abspath(arguments.repo_root))
    except OSError as error:
        print(f"copy placeholder check error: {error}", file=sys.stderr)
        return 2
    if errors:
        for error in errors:
            print(f"typed-copy placeholder violation: {error}", file=sys.stderr)
        return 1
    print(
        f"Typed copy resources accept String arguments ({checked} resource definitions checked across "
        f"{strings} string and {plurals} plural bindings)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
