#include "memory/detectors/legacy_map_identity_detector.h"

#include <cassert>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <string>
#include <vector>

using duckdetector::memory::MapEntry;
using duckdetector::memory::FindingSeverity;
using duckdetector::memory::inspect_legacy_map_identities;

int main() {
    MapEntry exec{};
    exec.path = "/memfd:jit-cache (deleted)";
    exec.readable = true;
    exec.executable = true;
    exec.inode = 41;
    MapEntry read = exec;
    read.executable = false;
    read.inode = 42;
    auto findings = inspect_legacy_map_identities({exec, read});
    assert(findings.size() == 1);
    assert(findings[0].label == "ART app JIT cache view identity differs");
    assert(findings[0].severity == FindingSeverity::kLow);

    read.inode = exec.inode;
    assert(inspect_legacy_map_identities({exec, read}).empty());
    // ART on newer releases can provide an RW non-executable alias.
    read.readable = true;
    read.writable = true;
    read.inode = 44;
    auto rw_alias = inspect_legacy_map_identities({exec, read});
    assert(rw_alias.size() == 1);
    assert(rw_alias[0].severity == FindingSeverity::kLow);

    // NativeTest treats multiple executable JIT backing inodes as a positive,
    // while an unmatched readable/writable alias remains diagnostic only.
    MapEntry exec2 = exec;
    exec2.inode = 45;
    auto multiple = inspect_legacy_map_identities({exec, exec2, read});
    assert(!multiple.empty());
    bool has_native_test_positive = false;
    bool has_unpaired_diagnostic = false;
    for (const auto &finding : multiple) {
        if (finding.label == "Multiple ART app JIT cache backing inodes") {
            assert(finding.severity == FindingSeverity::kHigh);
            has_native_test_positive = true;
        } else if (finding.label == "ART app JIT cache view identity differs") {
            assert(finding.severity == FindingSeverity::kLow);
            has_unpaired_diagnostic = true;
        } else {
            assert(false && "unexpected JIT cache observation");
        }
    }
    assert(has_native_test_positive);
    // Two executable mappings cannot be paired with a single RW alias.
    assert(!has_unpaired_diagnostic);

    MapEntry ordinary{};
    ordinary.path = "/system/framework/other.jar";
    ordinary.inode = 321;
    assert(inspect_legacy_map_identities({ordinary}).empty());

    // A file that cannot be stat'ed is not a positive tampering verdict.
    ordinary.path = "/system/framework/framework.jar";
    auto unavailable = inspect_legacy_map_identities({ordinary});
    if (!unavailable.empty()) {
        assert(unavailable[0].severity != FindingSeverity::kHigh);
    }
    MapEntry legacy{};
    legacy.path = "[anon:dalvik-zygote-jit-code-cache]";
    legacy.executable = true;
    assert(inspect_legacy_map_identities({legacy}).empty());
    auto legacy_duplicate = inspect_legacy_map_identities({legacy, legacy}, "/data/app/test", 29);
    assert(legacy_duplicate.size() == 1);
    assert(legacy_duplicate.front().label == "Multiple Android 10 anonymous zygote JIT mappings");
    assert(legacy_duplicate.front().severity == FindingSeverity::kHigh);
    MapEntry odex{};
    odex.path = "/data/app/duck-nonexistent-test/oat/arm64/base.odex";
    auto limited = inspect_legacy_map_identities({odex, odex}, "/data/app/duck-nonexistent-test", 35);
    assert(limited.size() == 1);
    assert(limited.front().label == "ART ODEX coverage limited");
    assert(inspect_legacy_map_identities({legacy, legacy}, "/data/app/duck-nonexistent-test", 30).empty());
    assert(inspect_legacy_map_identities({odex}, "/data/app/other", 35).empty());
    // NativeTest considers every executable absolute pathname, not only
    // system/app paths. An unavailable mapping must not consume a 12-row scan
    // budget and suppress a later genuine same-device inode mismatch.
    std::vector<MapEntry> many;
    for (int i = 0; i < 16; ++i) {
        MapEntry candidate{};
        candidate.path = "/tmp/duck-unavailable-mapping-fixture-" + std::to_string(i);
        candidate.executable = true;
        candidate.readable = true;
        candidate.inode = 1 + i;
        many.push_back(candidate);
    }
    struct stat backing{};
    assert(stat("/proc/self/exe", &backing) == 0);
    MapEntry mismatch{};
    mismatch.path = "/proc/self/exe";
    mismatch.executable = true;
    mismatch.readable = true;
    mismatch.inode = static_cast<uint64_t>(backing.st_ino) + 1;
    mismatch.dev_major = major(backing.st_dev);
    mismatch.dev_minor = minor(backing.st_dev);
    many.push_back(mismatch);
    auto all = inspect_legacy_map_identities(many);
    size_t unavailable_count = 0;
    size_t mismatch_count = 0;
    for (const auto &observation : all) {
        if (observation.label == "Executable other mapping backing unavailable") {
            ++unavailable_count;
        }
        if (observation.label == "Executable other mapping inode differs" &&
            observation.severity == FindingSeverity::kHigh) {
            ++mismatch_count;
        }
    }
    assert(unavailable_count == 16 && mismatch_count == 1);
    many.back().inode = static_cast<uint64_t>(backing.st_ino);
    auto match = inspect_legacy_map_identities(many);
    for (const auto &observation : match) {
        assert(observation.label != "Executable other mapping inode differs");
    }
    return 0;
}
