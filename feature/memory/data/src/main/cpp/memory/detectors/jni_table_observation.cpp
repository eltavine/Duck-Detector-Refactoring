// SPDX-License-Identifier: Apache-2.0
#include "memory/detectors/jni_table_observation.h"
#include "memory/common/page_access.h"

#include <array>
#include <cstddef>
#include <string_view>

namespace duckdetector::memory {
namespace {
// JNI 1.6 indices are ABI constants, shared by all four Android ABIs. Do not read
// reserved slots or later extensions on a runtime with a shorter table.
constexpr size_t kEnvFirst = offsetof(JNINativeInterface, GetVersion) / sizeof(uintptr_t);
constexpr size_t kEnvLast = offsetof(JNINativeInterface, GetObjectRefType) / sizeof(uintptr_t);
constexpr size_t kVmFirst = offsetof(JNIInvokeInterface, DestroyJavaVM) / sizeof(uintptr_t);
constexpr size_t kVmLast = offsetof(JNIInvokeInterface, AttachCurrentThreadAsDaemon) / sizeof(uintptr_t);
static_assert(kEnvFirst == 4 && kEnvLast == 232);
static_assert(kVmFirst == 3 && kVmLast == 7);

uintptr_t data_address(uintptr_t address) {
#if defined(__aarch64__)
    // Bionic can tag allocations. Compare the virtual address with maps while
    // preserving the original pointer and its allocation tag for the copy.
    return address & UINT64_C(0x00ffffffffffffff);
#else
    return address;
#endif
}

const MapEntry *locate(const std::vector<MapEntry> &maps, uintptr_t address, size_t width) {
    for (const auto &m : maps) {
        if (address >= m.start && address < m.end && width <= m.end - address) return &m;
    }
    return nullptr;
}

enum Origin : size_t { Art, Platform, Vendor, App, Anonymous, Other, Count };
constexpr std::array<const char *, Count> labels{"ART path", "platform", "vendor", "app path", "anonymous", "other"};

Origin origin(const MapEntry &m) {
    const std::string_view p(m.path);
    if (p.empty() || p.starts_with("[anon:")) return Anonymous;
    if (p.starts_with("/data/app/") || p.starts_with("/data/user/") || p.starts_with("/data/data/")) return App;
    if (p.starts_with("/vendor/") || p.starts_with("/odm/")) return Vendor;
    if (p.starts_with("/system/") || p.starts_with("/apex/") ||
        p.starts_with("/system_ext/") || p.starts_with("/product/")) {
        return p.ends_with("/libart.so") || p.ends_with("/libartd.so") ? Art : Platform;
    }
    return Other;
}

struct Audit {
    const std::vector<MapEntry> &maps;
    PipeMemoryReader reader;
    bool partial = false;
    bool review = false;
    std::string detail;

    template<class T>
    bool copy(uintptr_t address, T &value) {
        const auto *m = locate(maps, data_address(address), sizeof(value));
        return m && m->readable &&
            reader.read(address, sizeof(value), reinterpret_cast<uint8_t *>(&value));
    }

    template<size_t First, size_t Last>
    void inspect(const char *name, uintptr_t object) {
        detail += name;
        uintptr_t table = 0;
        if (!object || !copy(object, table) || !table) {
            partial = true;
            detail += ": table unavailable. ";
            return;
        }
        std::array<uintptr_t, Last + 1> entries{}, repeated{};
        const auto *page = locate(maps, data_address(table), sizeof(entries));
        if (!page || !copy(table, entries)) {
            partial = true;
            detail += ": unreadable or split table mapping. ";
            return;
        }
        // ART can swap tables for CheckJNI or JVMTI. Discard unstable attribution,
        // including a table modified in place between the two bounded snapshots.
        uintptr_t after = 0;
        if (!copy(table, repeated) || entries != repeated || !copy(object, after) || after != table) {
            partial = true;
            detail += ": table changed or unreadable. ";
            return;
        }

        detail += ": ";
        detail += labels[origin(*page)];
        detail += page->writable ? " (writable)" : " (not writable)";
        size_t resolved = 0;
        std::array<size_t, Count> counts{};
        const MapEntry *owner = nullptr;
        size_t shown = 0;
        for (size_t i = First; i <= Last; ++i) {
            const auto target = entries[i];
            if (!owner || target < owner->start || target >= owner->end) owner = locate(maps, target, 1);
            if (!owner || !target) {
                partial = true;
                continue;
            }
            ++resolved;
            const auto source = origin(*owner);
            ++counts[source];
            // A stable dispatch target in app or anonymous code warrants review. Legitimate
            // instrumentation can also install these handlers, including through JVMTI.
            if (!owner->executable || source == App || source == Anonymous) review = true;
            if ((source != Art || !owner->executable) && shown++ < 6) {
                detail += ", #" + std::to_string(i) + "=" + labels[source];
                if (!owner->executable) detail += " (non-executable)";
            }
        }
        detail += ", resolved " + std::to_string(resolved) + "/" + std::to_string(Last - First + 1);
        for (size_t i = 0; i < Count; ++i) {
            if (counts[i]) detail += std::string(", ") + labels[i] + "=" + std::to_string(counts[i]);
        }
        detail += ". ";
    }
};
}  // namespace

Finding observe_jni_tables(JNIEnv *env, JavaVM *vm, const std::vector<MapEntry> &maps) {
    Audit audit{maps, {}, false, false, {}};
    audit.inspect<kVmFirst, kVmLast>("JavaVM", reinterpret_cast<uintptr_t>(vm));
    audit.inspect<kEnvFirst, kEnvLast>("JNIEnv", reinterpret_cast<uintptr_t>(env));
    audit.detail += "JVMTI and CheckJNI can change dispatch. Paths or writable pages alone do not establish interception.";
    return {"LINKER", "JNI_TABLES", "JNI table observations", audit.detail,
            audit.review ? FindingSeverity::kMedium : FindingSeverity::kLow, false, {},
            audit.partial ? FindingCoverage::kIncomplete : FindingCoverage::kUnspecified};
}
}  // namespace duckdetector::memory
