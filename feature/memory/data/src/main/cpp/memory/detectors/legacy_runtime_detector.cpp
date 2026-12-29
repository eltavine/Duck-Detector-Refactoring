#include "memory/detectors/legacy_runtime_detector.h"
#include "memory/common/native_copy.h"
#include "memory/common/maps_reader.h"
#include "memory/common/page_access.h"
#include <algorithm>
#include <array>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <limits>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <string_view>
#include <dlfcn.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace duckdetector::memory {
namespace {
Finding note(const char *label, std::string detail, FindingSeverity severity = FindingSeverity::kLow,
             FindingCoverage coverage = FindingCoverage::kUnspecified,
             copy::CopyText label_copy = {}, copy::CopyText detail_copy = {}) {
    Finding result{.section = "LINKER", .category = "NATIVE_BRIDGE",
                   .label = label, .detail = std::move(detail),
                   .severity = severity, .coverage = coverage};
    result.label_copy = std::move(label_copy);
    result.detail_copy = std::move(detail_copy);
    return result;
}
using BridgeFlag = bool (*)();

constexpr std::array<const char*, 3> kBridgeNames{
    "NativeBridgeError", "NativeBridgeAvailable", "NativeBridgeInitialized"};
constexpr std::array<const char*, 3> kLegacyNames{
    "_ZN7android17NativeBridgeErrorEv", "_ZN7android21NativeBridgeAvailableEv",
    "_ZN7android23NativeBridgeInitializedEv"};
using BridgeFlags = std::array<BridgeFlag, 3>;

#if defined(__LP64__)
// NativeTest resolves the three existing exported routines in the process image.
// Do not load a second libnativebridge, mutate the namespace, or resolve arbitrary
// private symbols. Accept only an unambiguous loader image with matching file,
// executable mapping, and entry bytes for these fixed, read-only APIs.
struct BridgeImage {
    std::string path;
    uintptr_t bias = 0;
    unsigned count = 0;
};
int collect_bridge(dl_phdr_info* info, size_t, void* opaque) {
    if (!info || !info->dlpi_name) return 0;
    const std::string path(info->dlpi_name);
    if (!path.ends_with("/libnativebridge.so") || !is_system_path(path)) return 0;
    auto& result = *static_cast<BridgeImage*>(opaque);
    ++result.count;
    result.path = path;
    result.bias = info->dlpi_addr;
    return 0;
}
bool range(size_t offset, size_t length, size_t total) {
    return offset <= total && length <= total - offset;
}
template<class T> bool read_object(const std::vector<uint8_t>& file, size_t offset, T& object) {
    if (!range(offset, sizeof(T), file.size())) return false;
    std::memcpy(&object, file.data() + offset, sizeof(T));
    return true;
}
BridgeFlags mapped_bridge_flags(const std::vector<MapEntry>& maps) {
    BridgeFlags result{};
    BridgeImage image;
    dl_iterate_phdr(collect_bridge, &image);
    if (image.count != 1) return result;
    ScopedFd fd(open(image.path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    struct stat st{};
    if (!fd.valid() || fstat(fd.get(), &st) || !S_ISREG(st.st_mode) ||
        st.st_size < static_cast<off_t>(sizeof(Elf64_Ehdr)) || st.st_size > 1024 * 1024)
        return result;
    std::vector<uint8_t> file(static_cast<size_t>(st.st_size));
    size_t done = 0;
    while (done < file.size()) {
        const ssize_t n = TEMP_FAILURE_RETRY(pread(fd.get(), file.data() + done, file.size() - done, done));
        if (n <= 0) return {};
        done += static_cast<size_t>(n);
    }
    Elf64_Ehdr eh{};
    if (!read_object(file, 0, eh) || std::memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_ident[EI_DATA] != ELFDATA2LSB ||
        eh.e_type != ET_DYN || eh.e_shentsize != sizeof(Elf64_Shdr) || !eh.e_shnum ||
        !range(eh.e_shoff, static_cast<size_t>(eh.e_shnum) * sizeof(Elf64_Shdr), file.size())) return {};
#if defined(__aarch64__)
    if (eh.e_machine != EM_AARCH64) return {};
#elif defined(__x86_64__)
    if (eh.e_machine != EM_X86_64) return {};
#else
    return {};
#endif
    PipeMemoryReader reader;
    if (!reader.available()) return {};
    std::array<bool, 3> modern{};
    for (size_t i = 0; i < eh.e_shnum; ++i) {
        Elf64_Shdr table{}, strings{};
        if (!read_object(file, eh.e_shoff + i * sizeof(table), table)) return {};
        if (table.sh_type != SHT_DYNSYM) continue;
        if (table.sh_entsize != sizeof(Elf64_Sym) || table.sh_size % sizeof(Elf64_Sym) ||
            table.sh_link >= eh.e_shnum || !range(table.sh_offset, table.sh_size, file.size()) ||
            !read_object(file, eh.e_shoff + table.sh_link * sizeof(strings), strings) ||
            strings.sh_type != SHT_STRTAB || !range(strings.sh_offset, strings.sh_size, file.size())) return {};
        for (size_t off = 0; off < table.sh_size; off += sizeof(Elf64_Sym)) {
            Elf64_Sym sym{};
            if (!read_object(file, table.sh_offset + off, sym)) return {};
            const auto binding = ELF64_ST_BIND(sym.st_info);
            const auto visibility = (sym.st_other & 0x03U);
            if (ELF64_ST_TYPE(sym.st_info) != STT_FUNC ||
                (binding != STB_GLOBAL && binding != STB_WEAK) ||
                (visibility != STV_DEFAULT && visibility != STV_PROTECTED) ||
                sym.st_shndx == SHN_UNDEF ||
                sym.st_shndx >= eh.e_shnum || sym.st_name >= strings.sh_size) continue;
            const char* name = reinterpret_cast<const char*>(file.data() + strings.sh_offset + sym.st_name);
            const auto* end = static_cast<const char*>(std::memchr(name, 0, strings.sh_size - sym.st_name));
            if (!end) return {};
            const std::string_view view(name, static_cast<size_t>(end - name));
            size_t index = kBridgeNames.size();
            for (size_t n = 0; n < kBridgeNames.size(); ++n) {
                if (view == kBridgeNames[n] || (view == kLegacyNames[n] && !modern[n])) {
                    index = n;
                    break;
                }
            }
            if (index == kBridgeNames.size()) continue;
            Elf64_Shdr section{};
            if (!read_object(file, eh.e_shoff + sym.st_shndx * sizeof(section), section) ||
                !(section.sh_flags & SHF_EXECINSTR) || sym.st_value < section.sh_addr ||
                sym.st_size == 0 || sym.st_size > 256 ||
                !range(sym.st_value - section.sh_addr, sym.st_size, section.sh_size) ||
                !range(section.sh_offset, section.sh_size, file.size()) ||
                sym.st_value > std::numeric_limits<uintptr_t>::max() - image.bias) continue;
            const auto address = static_cast<uintptr_t>(image.bias + sym.st_value);
            const auto offset = section.sh_offset + sym.st_value - section.sh_addr;
            const auto map = find_entry_for_address(maps, address);
            if (!map || !map->readable || !map->executable || map->writable ||
                map->path != image.path || sym.st_size > map->end - address ||
                map->inode != static_cast<uint64_t>(st.st_ino) ||
                map->dev_major != major(st.st_dev) || map->dev_minor != minor(st.st_dev) ||
                map->offset + address - map->start != offset) continue;
            std::array<uint8_t, 256> code{};
            if (!reader.read(address, sym.st_size, code.data()) ||
                std::memcmp(code.data(), file.data() + offset, sym.st_size)) continue;
            result[index] = reinterpret_cast<BridgeFlag>(address);
            modern[index] = view == kBridgeNames[index];
        }
    }
    struct stat after{};
    if (fstat(fd.get(), &after) || after.st_ino != st.st_ino || after.st_dev != st.st_dev ||
        after.st_size != st.st_size || after.st_mtim.tv_sec != st.st_mtim.tv_sec ||
        after.st_mtim.tv_nsec != st.st_mtim.tv_nsec || after.st_ctim.tv_sec != st.st_ctim.tv_sec ||
        after.st_ctim.tv_nsec != st.st_ctim.tv_nsec) return {};
    return result;
}
#endif

std::vector<Finding> native_bridge_state(const std::vector<MapEntry>& maps) {
    std::vector<Finding> result;
    // NativeTest FindNativeBridge calls NativeBridgeError() without interpreting
    // its precise meaning: AOSP defines it as had_error, *not* bridge activity.
    // RTLD_NOLOAD avoids importing a new bridge into the calling process.
    void *handle = dlopen("libnativebridge.so", RTLD_NOW | RTLD_NOLOAD);
    if (!handle) {
        for (const auto& entry : maps) {
            if (entry.offset == 0 && entry.path.ends_with("/libnativebridge.so")) {
                handle = dlopen(entry.path.c_str(), RTLD_NOW | RTLD_NOLOAD);
                if (handle) break;
            }
        }
    }
    auto symbol = [handle, &maps](const char *name, const char* legacy) -> BridgeFlag {
        auto address = dlsym(handle ? handle : RTLD_DEFAULT, name);
        if (!address) address = dlsym(handle ? handle : RTLD_DEFAULT, legacy);
        if (!address) return nullptr;
        const auto entry = find_entry_for_address(maps, reinterpret_cast<uintptr_t>(address));
        if (!entry || !entry->executable || !is_system_path(entry->path) ||
            !entry->path.ends_with("/libnativebridge.so")) return nullptr;
        return reinterpret_cast<BridgeFlag>(address);
    };
    BridgeFlags flags{};
    for (size_t i = 0; i < flags.size(); ++i) flags[i] = symbol(kBridgeNames[i], kLegacyNames[i]);
    const char* source = "app linker";
    copy::CopyText source_copy = copy::NativeBridgeSourceAppLinker();
#if defined(__LP64__)
    if (std::any_of(flags.begin(), flags.end(), [](auto f) { return !f; })) {
        const auto mapped = mapped_bridge_flags(maps);
        bool used_mapped = false;
        for (size_t i = 0; i < flags.size(); ++i) {
            if (!flags[i] && mapped[i]) {
                flags[i] = mapped[i];
                used_mapped = true;
            }
        }
        if (used_mapped) {
            source = "verified loaded ELF exports";
            source_copy = copy::NativeBridgeSourceVerifiedLoadedExports();
        }
    }
#endif
    const auto error = flags[0], available = flags[1], initialized = flags[2];
    if (!error && !available && !initialized) {
        const bool mapped = std::any_of(maps.begin(), maps.end(), [](const MapEntry& entry) {
            return entry.path.ends_with("/libnativebridge.so");
        });
        const bool unavailable = mapped || maps.empty();
        result.push_back(note(unavailable ? "NativeBridge state unavailable" : "NativeBridge not loaded",
            unavailable ? "Loaded bridge exports could not be resolved and verified." :
            "No mapped NativeBridge library; optional observation not applicable.",
            FindingSeverity::kLow, unavailable ? FindingCoverage::kIncomplete : FindingCoverage::kNotApplicable,
            unavailable ? copy::NativeBridgeStateUnavailable() : copy::NativeBridgeNotLoaded(),
            unavailable ? copy::NativeBridgeDetailExportsUnverified() : copy::NativeBridgeDetailNotLoaded()));
        if (handle) dlclose(handle);
        return result;
    }
    const bool nativeBridgeError = error != nullptr && error();
    if (nativeBridgeError) {
        result.push_back(note("NativeTest NativeBridgeError positive",
            "NativeTest FindNativeBridge sets its injection bit when NativeBridgeError() is true. "
            "AOSP defines this as an earlier NativeBridge error, not proof of injected code.",
            FindingSeverity::kHigh, FindingCoverage::kUnspecified,
            copy::NativeBridgeErrorPositive(), copy::NativeBridgeDetailErrorPositive()));
    }
    if (error != nullptr && available != nullptr && initialized != nullptr) {
        const bool hasError = nativeBridgeError;
        const bool isAvailable = available();
        const bool isInitialized = initialized();
        const auto flag_token = [](bool value) {
            return value ? copy::NativeBridgeTokenTrue() : copy::NativeBridgeTokenFalse();
        };
        result.push_back(note("Android NativeBridge runtime state",
                    std::string("NativeBridgeError=") + (hasError ? "true" : "false") +
                    "; Available=" + (isAvailable ? "true" : "false") +
                    "; Initialized=" + (isInitialized ? "true" : "false") +
                    "; source=" + source + ". AOSP states these are runtime translation and error flags, "
                    "not injection or root proof.", FindingSeverity::kLow, FindingCoverage::kUnspecified,
                    copy::NativeBridgeRuntimeState(),
                    copy::NativeBridgeDetailRuntimeState(flag_token(hasError), flag_token(isAvailable),
                                                         flag_token(isInitialized), source_copy)));
    } else {
        const bool availableValue = available && available();
        const bool initializedValue = initialized && initialized();
        const std::string errorState = error ? (nativeBridgeError ? "true" : "false") : "unavailable";
        const std::string availableState = available ? (availableValue ? "true" : "false") : "unavailable";
        const std::string initializedState = initialized ? (initializedValue ? "true" : "false") : "unavailable";
        const auto partial_token = [](bool present, bool value) {
            if (!present) return copy::NativeBridgeTokenUnavailable();
            return value ? copy::NativeBridgeTokenTrue() : copy::NativeBridgeTokenFalse();
        };
        result.push_back(note("NativeBridge state unavailable", "Partial API state: Error=" + errorState +
            "; Available=" + availableState + "; Initialized=" + initializedState + ". No injection verdict.",
            FindingSeverity::kLow, FindingCoverage::kIncomplete, copy::NativeBridgeStateUnavailable(),
            copy::NativeBridgeDetailPartialState(
                partial_token(error != nullptr, nativeBridgeError),
                partial_token(available != nullptr, availableValue),
                partial_token(initialized != nullptr, initializedValue))));
    }
    if (handle) dlclose(handle);
    return result;
}

} // namespace

std::vector<Finding> inspect_legacy_runtime_state(const std::vector<MapEntry>& maps) {
    // TracerPid is owned by the existing Zygisk thread probe.
    return native_bridge_state(maps);
}
} // namespace duckdetector::memory
