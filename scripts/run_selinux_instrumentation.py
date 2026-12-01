#!/usr/bin/env python3
"""Build/install a matching APK pair and exercise instrumentation.

Never uninstalls packages, clears app data, reboots, or toggles SELinux Hide.
All reports are retained, including incomplete/crashed instrumentation runs.
Release mode verifies the test runner only: SELinux tests reference project
classes and require a matching non-minified Debug target.
"""

import argparse
import datetime
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP = "com.eltavine.duckdetector"
TEST = APP + ".test/androidx.test.runner.AndroidJUnitRunner"


def instrument_succeeded(output: str, returncode: int) -> bool:
    """adb's exit code is *not* the instrumentation result code."""
    return (
        returncode == 0
        and "INSTRUMENTATION_CODE: -1" in output
        and re.search(r"(?m)^OK \([1-9]\d* tests?\)$", output) is not None
        and "INSTRUMENTATION_RESULT: shortMsg=" not in output
        and "FAILURES!!!" not in output
        and "INSTRUMENTATION_STATUS: stack=" not in output
        and not re.search(r"(?m)^INSTRUMENTATION_STATUS_CODE: -[34]\s*$", output)
    )


def run(args: list[str], timeout: int = 180, *, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(
            f"Command failed ({result.returncode}): {' '.join(args)}\n"
            f"{result.stdout[-1500:]}\n{result.stderr[-1500:]}"
        )
    return result


def apk_from_metadata(directory: Path) -> Path:
    metadata = json.loads((directory / "output-metadata.json").read_text())
    paths = [directory / item["outputFile"] for item in metadata["elements"]]
    if len(paths) != 1 or not paths[0].is_file():
        raise RuntimeError(f"Expected exactly one APK in {directory}: {paths}")
    return paths[0]


def apk_defines_class(apk: Path, descriptor: str) -> bool:
    """Check DEX class_defs; a mere string/method reference is insufficient."""
    target = descriptor.encode()
    with zipfile.ZipFile(apk) as archive:
        for name in archive.namelist():
            if not re.fullmatch(r"classes\d*\.dex", name):
                continue
            dex = archive.read(name)
            if target not in dex:
                continue
            strings_size, strings_offset = struct.unpack_from("<II", dex, 0x38)
            types_size, types_offset = struct.unpack_from("<II", dex, 0x40)
            classes_size, classes_offset = struct.unpack_from("<II", dex, 0x60)
            for index in range(classes_size):
                type_index = struct.unpack_from("<I", dex, classes_offset + 32 * index)[0]
                if type_index >= types_size:
                    continue
                string_index = struct.unpack_from("<I", dex, types_offset + 4 * type_index)[0]
                if string_index >= strings_size:
                    continue
                offset = struct.unpack_from("<I", dex, strings_offset + 4 * string_index)[0]
                # DEX string_data_item starts with ULEB128 UTF-16 length.
                for _ in range(5):
                    byte = dex[offset]
                    offset += 1
                    if byte < 128:
                        break
                if dex[offset:offset + len(target) + 1] == target + b"\0":
                    return True
    return False


def validate_runner_dependencies(app_apk: Path, test_apk: Path, *, debuggable: bool) -> None:
    """Debug instrumentation can resolve classes from either APK; minified bootstrap cannot."""
    for descriptor in ("Lkotlin/jvm/internal/Intrinsics;", "Landroidx/tracing/Trace;"):
        if apk_defines_class(test_apk, descriptor):
            continue
        if debuggable and apk_defines_class(app_apk, descriptor):
            continue
        source = "test or target APK" if debuggable else "self-contained test APK"
        raise RuntimeError(f"Instrumentation dependency {descriptor} missing from {source}")


def select_test_class(debuggable: bool, expected_timing: str | None) -> str:
    if not debuggable:
        if expected_timing is not None:
            raise RuntimeError("SELinux detector timing assertions require a matching Debug target")
        return APP + ".InstrumentationBootstrapTest#testRuntimeIsIndependentOfTargetApk"
    if expected_timing is not None:
        return APP + ".AppZygoteTimingRuntimeTest#collectParentTimingTwice"
    return APP + ".DetectorRuntimeSmokeTest#scanSelectedDetectorTwice"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True, help="ADB serial, e.g. 100.80.64.159:33445")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--no-install", action="store_true")
    parser.add_argument("--keep-target-app", action="store_true",
                        help="Install only the test APK; for an already-installed matching release target")
    parser.add_argument("--allow-minified-target", action="store_true",
                        help="Permit an R8-shrunk non-debuggable target when the test APK is self-contained")
    parser.add_argument("--output", type=Path, default=ROOT / "build/instrumentation-selinux")
    parser.add_argument("--expected-timing", choices=("positive", "negative"))
    args = parser.parse_args()
    if not 1 <= args.rounds <= 20:
        parser.error("--rounds must be between 1 and 20")
    args.output.mkdir(parents=True, exist_ok=True)
    adb = ["adb", "-s", args.serial]
    if not args.no_build:
        env = os.environ.copy()
        env.setdefault("ANDROID_HOME", "/opt/android-sdk")
        env.setdefault("ANDROID_SDK_ROOT", env["ANDROID_HOME"])
        command = ["./gradlew", ":app:assembleDebug", ":app:assembleDebugAndroidTest",
                   "-Pduckdetector.android.ndk=30.0.16248370", "--offline", "--console=plain"]
        with (args.output / "build.log").open("w") as log:
            result = subprocess.run(command, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            print("Build failed; see build.log", file=sys.stderr)
            return 1

    app_apk = apk_from_metadata(ROOT / "app/build/outputs/apk/debug")
    test_apk = apk_from_metadata(ROOT / "app/build/outputs/apk/androidTest/debug")
    print(f"Matched build pair: {app_apk.name}, {test_apk.name}", flush=True)
    if not args.no_install:
        # -r retains app data. A signature mismatch fails safely; do not uninstall.
        for apk in ((test_apk,) if args.keep_target_app else (app_apk, test_apk)):
            print(run(adb + ["install", "-r", "-t", str(apk)], timeout=180).stdout.strip(), flush=True)

    details = run(adb + ["shell", "dumpsys", "package", APP], timeout=25).stdout
    if args.keep_target_app:
        build_info = json.loads((ROOT / "app/build/outputs/apk/debug/output-metadata.json").read_text())
        version = build_info["elements"][0]["versionName"]
        if f"versionName={version}" not in details:
            raise RuntimeError(f"Installed app does not match tested source version {version}; "
                               "do not run against an unrelated Release build")
    debuggable = re.search(r"pkgFlags=\[[^\]]*\bDEBUGGABLE\b", details) is not None
    if not args.allow_minified_target and not debuggable:
        raise RuntimeError("Target APK is not debuggable; install the matching debug build pair first")
    if not debuggable and args.expected_timing:
        raise RuntimeError("SELinux detector timing assertions require a matching Debug target, "
                           "not an independently R8-minified APK")
    validate_runner_dependencies(app_apk, test_apk, debuggable=debuggable)
    # R8 may change both internal class names and method signatures. A test
    # compiled against Debug cannot safely introspect a Release detector.
    test_class = select_test_class(debuggable, args.expected_timing)
    print("Test mode: " + test_class, flush=True)
    completed = []
    for i in range(1, args.rounds + 1):
        run(adb + ["shell", "am", "force-stop", APP], timeout=20)
        command = adb + ["shell", "am", "instrument", "-w", "-r", "-e", "class",
                         test_class,
                         "-e", "detectorId", "selinux", "-e", "requireAppZygoteTiming", "true"]
        if args.expected_timing:
            command += ["-e", "expectedAppZygoteTiming", args.expected_timing]
        command += [TEST]
        try:
            result = run(command, timeout=100, check=False)
            raw = result.stdout + "\n" + result.stderr
            code = result.returncode
        except subprocess.TimeoutExpired as error:
            raw = f"HOST_TIMEOUT: {error}\n"
            code = 124
        (args.output / f"instrument-{i}.txt").write_text(raw)
        try:
            # Read-only logs; do not erase logcat on a shared development device.
            logs = run(adb + ["logcat", "-d", "-v", "threadtime", "-b", "main,system,crash",
                              "-s", "DetectorRuntimeSmoke:I", "DuckZygotePreload:I",
                              "DuckSelinuxCarrier:I", "AndroidRuntime:E", "ActivityManager:W",
                              "ActivityTaskManager:W", "TestRunner:I", "*:S"], timeout=25).stdout
            (args.output / f"logcat-{i}.txt").write_text(logs)
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            (args.output / f"logcat-{i}.error.txt").write_text(str(error))
        success = instrument_succeeded(raw, code)
        record = {"round": i, "passed": success, "adb_exit": code,
                  "terminal_code": re.findall(r"INSTRUMENTATION_CODE: (-?\d+)", raw),
                  "error": re.findall(r"INSTRUMENTATION_RESULT: shortMsg=(.*)", raw),
                  "test_class": test_class, "expected_timing": args.expected_timing}
        completed.append(record)
        (args.output / "summary.json").write_text(json.dumps({"device": args.serial,
            "recorded_at": datetime.datetime.now().astimezone().isoformat(),
            "rounds": completed}, indent=2) + "\n")
        print(f"Round {i}/{args.rounds}: {'PASS' if success else 'FAIL'} "
              f"adb={code}, terminal={record['terminal_code']}, error={record['error']}", flush=True)
    print(f"Saved full instrumentation output and logcat to {args.output}")
    return 0 if all(item["passed"] for item in completed) else 1


if __name__ == "__main__":
    sys.exit(main())
