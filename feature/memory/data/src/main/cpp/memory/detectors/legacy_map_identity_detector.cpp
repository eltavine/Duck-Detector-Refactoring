#include "memory/detectors/legacy_map_identity_detector.h"
#include "memory/common/maps_reader.h"
#include "memory/common/native_copy.h"

#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <fcntl.h>
#include <unistd.h>
#include <array>
#include <algorithm>
#include <cerrno>
#include <map>
#include <set>
#include <sstream>
#include <string_view>
#include <utility>

namespace duckdetector::memory {
namespace {

enum class CacheGroup { kNone, kApp, kZygote };

CacheGroup classify_cache(std::string_view path) {
    // Preserve the names used by Android ART on Android 10–16. A name alone
    // is never evidence of a root framework: ART legitimately maps both a
    // writable/non-executable view and an executable view of a memfd.
    constexpr std::array<std::string_view, 5> kAppNames{
            "/memfd:jit-cache", "/memfd:/jit-cache",
            "/dev/ashmem/jit-cache", "/dev/ashmem//jit-cache",
            "/dev/ashmem/dalvik-jit-code-cache"};
    constexpr std::array<std::string_view, 4> kZygoteNames{
            "/memfd:jit-zygote-cache", "/memfd:/jit-zygote-cache",
            "/dev/ashmem/jit-zygote-cache", "/dev/ashmem//jit-zygote-cache"};
    for (auto prefix : kZygoteNames) if (path.starts_with(prefix)) return CacheGroup::kZygote;
    for (auto prefix : kAppNames) if (path.starts_with(prefix)) return CacheGroup::kApp;
    return CacheGroup::kNone;
}

Finding evidence(std::string title, std::string detail, FindingSeverity severity,
                 copy::CopyText labelCopy, copy::CopyText detailCopy,
                 FindingCoverage coverage = FindingCoverage::kUnspecified) {
    return Finding{.section = "MAPS", .category = "SMAPS",
                   .label = std::move(title), .detail = std::move(detail),
                   .severity = severity, .coverage = coverage,
                   .label_copy = std::move(labelCopy), .detail_copy = std::move(detailCopy)};
}

bool named_framework_jar(const std::string &path) {
    // AOSP system/framework/framework.jar path only; maps with a deleted
    // suffix cannot be stat'ed by that name, and other @ suffixes are not
    // necessarily this jar's backing file.
    return path == "/system/framework/framework.jar";
}

struct ObservedCache {
    // AOSP ART legitimately uses multiple memfds with the same label across
    // generations. Do not compare unrelated inode identities as a verdict.
    std::set<std::uint64_t> executable_inodes;
    std::set<std::uint64_t> writable_inodes;
    std::set<std::uint64_t> readonly_inodes;
};

bool regular_executable_candidate(const MapEntry &entry) {
    if (!entry.executable || entry.inode == 0 || entry.path.empty() ||
        entry.path.find(" (deleted)") != std::string::npos ||
        entry.path.find('!') != std::string::npos) return false;
    // NativeTest FindMemory checks executable absolute-path mappings, regardless
    // of the image's directory. Only skip pseudo- and archive-backed paths.
    return entry.path.starts_with('/') && !entry.path.starts_with("/dev/zero");
}

bool own_odex_path(const std::string &path, const std::string &install_dir) {
    return !install_dir.empty() && install_dir != "/" && path.starts_with(install_dir + "/oat/") &&
           path.ends_with(".odex") &&
           path.find(" (deleted)") == std::string::npos;
}

// NativeTest scanned a mapped ODEX VMA for this option with an unchecked
// pointer. Here scan bounded, explicit file bytes so unmapped/PROT_NONE data
// cannot cause a segmentation fault. Marker presence alone is not a root verdict.
enum class OdexState { kAbsent, kPresent, kLimited };
OdexState odex_inline_limit(const MapEntry &entry) {
    constexpr std::string_view marker = "inline-max-code-units=";
    constexpr std::size_t budget = 4 * 1024 * 1024;
    const int fd = open(entry.path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return OdexState::kLimited;
    struct stat st{};
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        static_cast<uint64_t>(st.st_ino) != entry.inode || major(st.st_dev) != entry.dev_major || minor(st.st_dev) != entry.dev_minor) {
        close(fd); return OdexState::kLimited;
    }
    const auto size = static_cast<uint64_t>(st.st_size);
    const size_t limit = static_cast<size_t>(std::min<uint64_t>(size, budget));
    std::array<char, 4096> bytes{};
    std::string overlap;
    std::size_t offset = 0;
    auto state = size > budget ? OdexState::kLimited : OdexState::kAbsent;
    while (offset < limit) {
        const auto n = TEMP_FAILURE_RETRY(pread(fd, bytes.data(), std::min(bytes.size(), limit - offset), static_cast<off_t>(offset)));
        if (n <= 0) { state = OdexState::kLimited; break; }
        std::string chunk = overlap + std::string(bytes.data(), static_cast<std::size_t>(n));
        if (chunk.find(marker) != std::string::npos) {
            state = OdexState::kPresent;
            break;
        }
        overlap = chunk.substr(chunk.size() > marker.size()
                                       ? chunk.size() - marker.size() : 0);
        offset += static_cast<std::size_t>(n);
    }
    struct stat after{};
    if (fstat(fd, &after) != 0 || after.st_size != st.st_size ||
        after.st_mtim.tv_sec != st.st_mtim.tv_sec || after.st_mtim.tv_nsec != st.st_mtim.tv_nsec ||
        after.st_ctim.tv_sec != st.st_ctim.tv_sec || after.st_ctim.tv_nsec != st.st_ctim.tv_nsec) {
        state = OdexState::kLimited;
    }
    close(fd);
    return state;
}

} // namespace

std::vector<Finding> inspect_legacy_map_identities(const std::vector<MapEntry> &maps, const std::string &install_dir, int sdk) {
    std::vector<Finding> findings;
    std::map<CacheGroup, ObservedCache> caches;
    std::set<std::string> statted_jars;
    std::set<std::string> checked_executables;
    std::set<std::string> inspected_odex;
    size_t anon_zygote_jit = 0;
    if (install_dir.empty() && sdk > 0) findings.push_back(evidence(
        "ART ODEX coverage limited", "Own application installation directory was not provided.",
        FindingSeverity::kLow, copy::LegacyMapOdexCoverageLimited(),
        copy::LegacyMapDetailOdexNoInstallDir(), FindingCoverage::kIncomplete));
    bool odex_budget_limited = false;
    for (const auto &entry : maps) {
        if (sdk == 29 && entry.executable && entry.path == "[anon:dalvik-zygote-jit-code-cache]") ++anon_zygote_jit;
        if (own_odex_path(entry.path, install_dir) && !inspected_odex.contains(entry.path)) {
            if (inspected_odex.size() >= 8) odex_budget_limited = true;
            else {
                inspected_odex.insert(entry.path);
                const auto state = odex_inline_limit(entry);
                if (state == OdexState::kPresent) findings.push_back(evidence(
                    "ART ODEX inlining option observed", entry.path + ": NativeTest FindMemory sets its futile-hide bit on this compiler option prefix.",
                    FindingSeverity::kHigh, copy::LegacyMapOdexInlineOption(),
                    copy::LegacyMapDetailOdexInlineOption(entry.path)));
                else if (state == OdexState::kLimited) findings.push_back(evidence(
                    "ART ODEX coverage limited", entry.path + ": backing identity, read or scan budget not verified.",
                    FindingSeverity::kLow, copy::LegacyMapOdexCoverageLimited(),
                    copy::LegacyMapDetailOdexScanUnverified(entry.path), FindingCoverage::kIncomplete));
            }
        }
        if (entry.inode == 0) continue;
        const auto group = classify_cache(entry.path);
        if (group != CacheGroup::kNone) {
            auto &state = caches[group];
            if (entry.executable) state.executable_inodes.insert(entry.inode);
            else if (entry.writable) state.writable_inodes.insert(entry.inode);
            else if (entry.readable) state.readonly_inodes.insert(entry.inode);
        }
        if (group == CacheGroup::kNone && regular_executable_candidate(entry) &&
            checked_executables.insert(entry.path + ":" + std::to_string(entry.dev_major) + ":" +
                std::to_string(entry.dev_minor) + ":" + std::to_string(entry.inode)).second) {
            const bool system = is_system_path(entry.path);
            struct stat mappedFile{};
            if (stat(entry.path.c_str(), &mappedFile) != 0 || !S_ISREG(mappedFile.st_mode)) {
                findings.push_back(evidence(
                    system ? "Executable system mapping backing unavailable" : "Executable other mapping backing unavailable",
                    entry.path + ": path stat unavailable; mapping identity cannot be verified",
                    FindingSeverity::kLow,
                    system ? copy::LegacyMapExecSystemBackingUnavailable() : copy::LegacyMapExecOtherBackingUnavailable(),
                    copy::LegacyMapDetailExecBackingUnavailable(entry.path), FindingCoverage::kIncomplete));
            } else if (major(mappedFile.st_dev) != entry.dev_major || minor(mappedFile.st_dev) != entry.dev_minor) {
                findings.push_back(evidence(
                    "Executable mapping device differs", entry.path +
                    ": mapped device differs from stat(path); overlay or namespace changes may explain it.",
                    FindingSeverity::kLow, copy::LegacyMapExecMappingDeviceDiffers(),
                    copy::LegacyMapDetailExecMappingDeviceDiffers(entry.path), FindingCoverage::kIncomplete));
            } else if (
                       static_cast<std::uint64_t>(mappedFile.st_ino) != entry.inode) {
                findings.push_back(evidence(
                    system ? "Executable system mapping inode differs" : "Executable other mapping inode differs",
                    entry.path + ": mapped and current path inodes differ on same device. "
                    "This may be a replaced file, update, or namespace change.",
                    FindingSeverity::kHigh,
                    system ? copy::LegacyMapExecSystemInodeDiffers() : copy::LegacyMapExecOtherInodeDiffers(),
                    copy::LegacyMapDetailExecInodeDiffers(entry.path)));
            }
        }
        if (!named_framework_jar(entry.path)) continue;
        const std::string identity = entry.path + ":" +
                                     std::to_string(entry.dev_major) + ":" +
                                     std::to_string(entry.dev_minor) + ":" +
                                     std::to_string(entry.inode);
        if (!statted_jars.insert(identity).second) continue;
        struct stat st{};
        if (stat(entry.path.c_str(), &st) != 0) {
            findings.push_back(evidence(
                    "Framework JAR backing identity unavailable",
                    entry.path + ": the current backing file could not be stat()ed; "
                    "mapping identity is unverified, not clean",
                    FindingSeverity::kLow, copy::LegacyMapFrameworkBackingUnavailable(),
                    copy::LegacyMapDetailFrameworkBackingUnavailable(entry.path), FindingCoverage::kIncomplete));
            continue;
        }
        const bool sameDevice =
                major(st.st_dev) == entry.dev_major && minor(st.st_dev) == entry.dev_minor;
        if (!sameDevice) {
            findings.push_back(evidence(
                    "Framework JAR mapped device differs",
                    entry.path + ": mapped device differs from stat(path). "
                    "Mount namespaces, overlayfs and bind mounts may explain this",
                    FindingSeverity::kLow, copy::LegacyMapFrameworkDeviceDiffers(),
                    copy::LegacyMapDetailFrameworkDeviceDiffers(entry.path), FindingCoverage::kIncomplete));
        } else if (static_cast<std::uint64_t>(st.st_ino) != entry.inode) {
            std::ostringstream out;
            out << entry.path << ": /proc/self/maps inode=" << entry.inode
                << " but stat(path) inode=" << st.st_ino
                << " on the same device; compare with a clean control image";
            findings.push_back(evidence(
                    "Framework JAR mapped inode differs",
                    out.str(), FindingSeverity::kHigh, copy::LegacyMapFrameworkInodeDiffers(),
                    copy::LegacyMapDetailFrameworkInodeDiffers(entry.path, entry.inode, st.st_ino)));
        }
    }
    if (anon_zygote_jit > 1) findings.push_back(evidence(
        "Multiple Android 10 anonymous zygote JIT mappings",
        std::to_string(anon_zygote_jit) + " executable legacy ART cache mappings; original NativeTest injection predicate.",
        FindingSeverity::kHigh, copy::LegacyMapMultipleAndroid10ZygoteJit(),
        copy::LegacyMapDetailMultipleAndroid10ZygoteJit(anon_zygote_jit)));
    if (odex_budget_limited) findings.push_back(evidence(
        "ART ODEX coverage limited", "Mapped ODEX file count exceeded scan budget.",
        FindingSeverity::kLow, copy::LegacyMapOdexCoverageLimited(),
        copy::LegacyMapDetailOdexBudgetExceeded(), FindingCoverage::kIncomplete));
    for (const auto &[group, state] : caches) {
        const std::string name = group == CacheGroup::kApp ? "ART app JIT" : "ART zygote JIT";
        const auto cachedCopy = group == CacheGroup::kApp
            ? copy::LegacyMapCacheApp() : copy::LegacyMapCacheZygote();
        if (state.executable_inodes.size() > 1 ||
            state.writable_inodes.size() > 1 || state.readonly_inodes.size() > 1) {
            findings.push_back(evidence(
                "Multiple " + name + " cache backing inodes",
                "Multiple " + name + " cache instances are present. NativeTest treats unequal "
                "backing inodes as an injection positive; ART cache churn can also explain them.",
                FindingSeverity::kHigh,
                group == CacheGroup::kApp ? copy::LegacyMapMultipleArtAppJitInodes()
                                            : copy::LegacyMapMultipleArtZygoteJitInodes(),
                copy::LegacyMapDetailMultipleCacheInodes(cachedCopy)));
        }
        // AOSP ART's dual views can be RX+R or RX+RW, according to release
        // and runtime phase. Compare only singleton pairs; multiple cache
        // instances cannot be paired from name alone.
        const auto &nonexec = !state.writable_inodes.empty()
                                  ? state.writable_inodes : state.readonly_inodes;
        if (nonexec.size() == 1 && state.executable_inodes.size() == 1 &&
            *nonexec.begin() != *state.executable_inodes.begin()) {
            findings.push_back(evidence(
                name + " cache view identity differs",
                name + ": singleton non-executable and executable views have different "
                "inodes. Independent JIT caches can explain this; inspect paired offsets.",
                FindingSeverity::kLow,
                group == CacheGroup::kApp ? copy::LegacyMapArtAppJitViewDiffers()
                                            : copy::LegacyMapArtZygoteJitViewDiffers(),
                copy::LegacyMapDetailCacheViewDiffers(cachedCopy), FindingCoverage::kIncomplete));
        }
    }
    return findings;
}

} // namespace duckdetector::memory
