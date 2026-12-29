/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "memory/detectors/legacy_vm_options_observation.h"
#include "memory/common/page_access.h"
#include "memory/common/native_copy.h"
#include <array>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/system_properties.h>
#include <limits>
#include <string_view>
#include <utility>

namespace duckdetector::memory {
namespace {
std::vector<Finding> note(const char* label, std::string detail, copy::CopyText labelCopy, copy::CopyText detailCopy,
                          FindingSeverity severity = FindingSeverity::kLow, FindingCoverage coverage = FindingCoverage::kUnspecified) {
    return {Finding{.section = "LINKER", .category = "VM_OPTIONS", .label = label,
                    .detail = std::move(detail), .severity = severity, .coverage = coverage,
                    .label_copy = std::move(labelCopy), .detail_copy = std::move(detailCopy)}};
}
#if defined(__LP64__)
// AndroidRuntime begins with its vptr and Vector<JavaVMOption>. The inspected
// AOSP VectorImpl header has a virtual destructor, storage, count, flags, item size.
// This is a private layout, so validate the shape and the live option prefix.
struct RuntimePrefix { uintptr_t vptr, vector_vptr, storage, count; uint32_t flags, padding; uintptr_t item_size; };
struct Option { uintptr_t string, extra; };
constexpr size_t kMaxOptions = 512;
// AArch64 Bionic malloc uses top-byte tagged data pointers. Normalize only
// addresses used for read-only map/range validation, not the stored vector fields.
uintptr_t data_address(uintptr_t p) {
#if defined(__aarch64__)
    return p & UINT64_C(0x00ffffffffffffff);
#else
    return p;
#endif
}
const MapEntry* containing(const std::vector<MapEntry>& maps, uintptr_t addr, size_t len) {
    addr = data_address(addr);
    for (const auto& m : maps) if (m.readable && addr >= m.start && addr < m.end && len <= m.end - addr) return &m;
    return nullptr;
}
bool range(size_t off, size_t len, size_t total) { return off <= total && len <= total - off; }
template<class T> bool load(const std::vector<uint8_t>& bytes, size_t off, T& out) {
    if (!range(off, sizeof(out), bytes.size())) return false;
    std::memcpy(&out, bytes.data() + off, sizeof(out)); return true;
}
bool add_signed(uintptr_t base, int64_t offset, uintptr_t& out) {
    if (offset >= 0) {
        if (static_cast<uint64_t>(offset) > std::numeric_limits<uintptr_t>::max() - base) return false;
        out = base + static_cast<uintptr_t>(offset);
    } else {
        const auto delta = static_cast<uint64_t>(-(offset + 1)) + 1;
        if (delta > base) return false;
        out = base - delta;
    }
    return true;
}

// AOSP getRuntime() only returns gCurRuntime. Recognize the exact two getter
// encodings observed on API 37 x86_64 and API 34/35 arm64 (including BTI); do not call a private
// library function or guess an address if the encoding differs.
bool getter_slot(uintptr_t pc, const uint8_t* code, size_t size, uintptr_t& slot) {
#if defined(__x86_64__)
    if (size != 8 || code[0] != 0x48 || code[1] != 0x8b || code[2] != 0x05 || code[7] != 0xc3 ||
        pc > std::numeric_limits<uintptr_t>::max() - 7) return false;
    int32_t displacement{}; std::memcpy(&displacement, code + 3, sizeof(displacement));
    return add_signed(pc + 7, displacement, slot);
#elif defined(__aarch64__)
    if (size == 16) {
        uint32_t landing{};
        std::memcpy(&landing, code, sizeof(landing));
        // BTI c is a landing pad, not part of the ADRP instruction's PC.
        if (landing != 0xd503245fU || pc > std::numeric_limits<uintptr_t>::max() - 4) return false;
        pc += 4;
        code += 4;
        size -= 4;
    }
    if (size != 12) return false;
    uint32_t insn[3]{}; std::memcpy(insn, code, sizeof(insn));
    if ((insn[0] & 0x9f00001fU) != 0x90000008U || (insn[1] & 0xffc003ffU) != 0xf9400100U ||
        insn[2] != 0xd65f03c0U) return false;
    const uint32_t raw = (((insn[0] >> 5) & 0x7ffffU) << 2) | ((insn[0] >> 29) & 3U);
    const int64_t imm = raw & (1U << 20) ? static_cast<int64_t>(raw) - (1LL << 21) : raw;
    return add_signed(pc & ~uintptr_t(4095), imm * 4096 + ((insn[1] >> 10) & 0xfffU) * 8, slot);
#else
    (void)pc; (void)code; (void)size; (void)slot; return false;
#endif
}

uintptr_t runtime_address(const std::vector<MapEntry>& maps, PipeMemoryReader& reader) {
    const MapEntry* image = nullptr;
    for (const auto& m : maps) if (m.readable && m.offset == 0 && m.inode && m.path.ends_with("/libandroid_runtime.so")) {
        if (image) return 0; // ambiguous mapping / namespace instance
        image = &m;
    }
    if (!image) return 0;
    ScopedFd fd(open(image->path.c_str(), O_RDONLY | O_CLOEXEC));
    struct stat st{};
    if (!fd.valid() || fstat(fd.get(), &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 16 * 1024 * 1024 ||
        static_cast<uint64_t>(st.st_ino) != image->inode || major(st.st_dev) != image->dev_major || minor(st.st_dev) != image->dev_minor) return 0;
    std::vector<uint8_t> bytes(static_cast<size_t>(st.st_size));
    size_t done = 0;
    while (done < bytes.size()) {
        const auto n = TEMP_FAILURE_RETRY(pread64(fd.get(), bytes.data() + done, bytes.size() - done, static_cast<off64_t>(done)));
        if (n <= 0) return 0;
        done += static_cast<size_t>(n);
    }
    Elf64_Ehdr eh{};
    if (!load(bytes, 0, eh) || std::memcmp(eh.e_ident, ELFMAG, SELFMAG) || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != ELFDATA2LSB || eh.e_type != ET_DYN || eh.e_shentsize != sizeof(Elf64_Shdr) ||
        eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 || eh.e_phnum > 256 || eh.e_shnum == 0 ||
        !range(eh.e_shoff, static_cast<size_t>(eh.e_shnum) * sizeof(Elf64_Shdr), bytes.size()) ||
        !range(eh.e_phoff, static_cast<size_t>(eh.e_phnum) * sizeof(Elf64_Phdr), bytes.size())) return 0;
#if defined(__x86_64__)
    if (eh.e_machine != EM_X86_64) return 0;
#elif defined(__aarch64__)
    if (eh.e_machine != EM_AARCH64) return 0;
#endif
    uintptr_t bias = 0;
    bool have_bias = false;
    std::vector<Elf64_Phdr> writable;
    for (size_t i = 0; i < eh.e_phnum; ++i) {
        Elf64_Phdr ph{}; load(bytes, eh.e_phoff + i * sizeof(ph), ph);
        if (ph.p_type != PT_LOAD) continue;
        if (ph.p_offset == 0 && ph.p_filesz >= sizeof(eh) && ph.p_vaddr <= image->start) { bias = image->start - ph.p_vaddr; have_bias = true; }
        if (ph.p_flags & PF_W) writable.push_back(ph);
    }
    if (!have_bias) return 0;
    uintptr_t target = 0;
    for (size_t i = 0; i < eh.e_shnum; ++i) {
        Elf64_Shdr table{}, strings{}; load(bytes, eh.e_shoff + i * sizeof(table), table);
        if (table.sh_type != SHT_DYNSYM) continue;
        if (table.sh_entsize != sizeof(Elf64_Sym) || table.sh_size % sizeof(Elf64_Sym) || table.sh_link >= eh.e_shnum ||
            !range(table.sh_offset, table.sh_size, bytes.size()) || !load(bytes, eh.e_shoff + table.sh_link * sizeof(strings), strings) ||
            strings.sh_type != SHT_STRTAB || !range(strings.sh_offset, strings.sh_size, bytes.size())) return 0;
        for (size_t pos = 0; pos < table.sh_size; pos += sizeof(Elf64_Sym)) {
            Elf64_Sym sym{}; load(bytes, table.sh_offset + pos, sym);
            if (ELF64_ST_TYPE(sym.st_info) != STT_FUNC || sym.st_shndx == SHN_UNDEF || sym.st_shndx >= eh.e_shnum || sym.st_name >= strings.sh_size) continue;
            const auto* name = reinterpret_cast<const char*>(bytes.data() + strings.sh_offset + sym.st_name);
            constexpr std::string_view key = "_ZN7android14AndroidRuntime10getRuntimeEv";
            if (strings.sh_size - sym.st_name <= key.size() || std::memcmp(name, key.data(), key.size()) || name[key.size()] != '\0') continue;
            Elf64_Shdr section{}; load(bytes, eh.e_shoff + sym.st_shndx * sizeof(section), section);
            if (!(section.sh_flags & SHF_EXECINSTR) || sym.st_value < section.sh_addr || sym.st_size > 16 ||
                !range(sym.st_value - section.sh_addr, sym.st_size, section.sh_size) || !range(section.sh_offset, section.sh_size, bytes.size()) ||
                sym.st_value > std::numeric_limits<uintptr_t>::max() - bias) return 0;
            const auto pc = bias + sym.st_value;
            const auto* mapped = containing(maps, pc, sym.st_size);
            const auto file_offset = section.sh_offset + sym.st_value - section.sh_addr;
            if (!mapped || !mapped->executable || mapped->inode != image->inode || mapped->dev_major != image->dev_major ||
                mapped->dev_minor != image->dev_minor || mapped->offset + pc - mapped->start != file_offset) return 0;
            std::array<uint8_t, 16> code{};
            if (!reader.read(pc, sym.st_size, code.data()) || std::memcmp(code.data(), bytes.data() + file_offset, sym.st_size)) return 0;
            uintptr_t slot{};
            if (!getter_slot(pc, code.data(), sym.st_size, slot) || slot < bias || (target && target != slot)) return 0;
            const auto vaddr = slot - bias;
            bool valid_data = false;
            for (const auto& ph : writable) if (vaddr >= ph.p_vaddr && range(vaddr - ph.p_vaddr, sizeof(uintptr_t), ph.p_memsz)) valid_data = true;
            if (!valid_data) return 0;
            target = slot;
        }
    }
    uintptr_t address{};
    const auto* data = containing(maps, target, sizeof(address));
    if (!target || !data || !reader.read(target, sizeof(address), reinterpret_cast<uint8_t*>(&address))) return 0;
    return address;
}
bool prefix(PipeMemoryReader& reader, const std::vector<MapEntry>& maps, uintptr_t address, std::string_view expected) {
    std::array<uint8_t, 32> buf{};
    return expected.size() <= buf.size() && containing(maps, address, expected.size()) &&
        reader.read(data_address(address), expected.size(), buf.data()) &&
        std::memcmp(buf.data(), expected.data(), expected.size()) == 0;
}
#endif
} // namespace

std::vector<Finding> inspect_legacy_vm_options(const std::vector<MapEntry>& maps) {
#if defined(__LP64__)
    PipeMemoryReader reader;
    if (!reader.available()) return note("VM options unavailable", "Safe memory reader unavailable.",
        copy::VmOptionsUnavailable(), copy::ReasonSafeMemoryReaderUnavailable(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    const auto address = data_address(runtime_address(maps, reader));
    if (!address) return note("VM options unavailable", "Exact mapped AndroidRuntime getter/data slot could not be verified.",
        copy::VmOptionsUnavailable(), copy::VmOptionsDetailGetterSlotUnverified(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    RuntimePrefix runtime{};
    if (!containing(maps, address, sizeof(runtime)) ||
        !reader.read(address, sizeof(runtime), reinterpret_cast<uint8_t*>(&runtime))) {
        return note("VM options unavailable", "AndroidRuntime object unreadable after getter verification.",
            copy::VmOptionsUnavailable(), copy::VmOptionsDetailRuntimeUnreadable(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    }
    if (runtime.item_size != sizeof(Option) || !runtime.count || runtime.count > kMaxOptions ||
        !containing(maps, runtime.vptr, sizeof(uintptr_t)) ||
        !containing(maps, runtime.vector_vptr, sizeof(uintptr_t)) ||
        !containing(maps, runtime.storage, runtime.count * sizeof(Option))) {
        return note("VM options unavailable", "Private AndroidRuntime/Vector layout failed controls; item size=" +
            std::to_string(runtime.item_size) + "; count=" + std::to_string(runtime.count) +
            "; runtime vptr mapped=" + (containing(maps, runtime.vptr, sizeof(uintptr_t)) ? "yes" : "no") +
            "; vector vptr mapped=" + (containing(maps, runtime.vector_vptr, sizeof(uintptr_t)) ? "yes" : "no") + ".",
            copy::VmOptionsUnavailable(),
            copy::VmOptionsDetailLayoutControlsFailed(std::to_string(runtime.item_size), std::to_string(runtime.count),
                containing(maps, runtime.vptr, sizeof(uintptr_t)) ? copy::TokenYes() : copy::TokenNo(),
                containing(maps, runtime.vector_vptr, sizeof(uintptr_t)) ? copy::TokenYes() : copy::TokenNo()),
            FindingSeverity::kLow, FindingCoverage::kIncomplete);
    }
    std::array<Option, kMaxOptions> options{};
    if (!reader.read(data_address(runtime.storage), runtime.count * sizeof(Option), reinterpret_cast<uint8_t*>(options.data()))) {
        return note("VM options unavailable", "Option vector could not be read.",
            copy::VmOptionsUnavailable(), copy::VmOptionsDetailVectorUnreadable(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    }
    size_t cpu = runtime.count;
    for (size_t i = 0; i < runtime.count; ++i) {
        const auto* m = containing(maps, options[i].string, 1);
        // These particular strings were startVm stack buffers. Never read or
        // log arbitrary option contents: only fixed prefixes in the stack VMA.
        if (m && m->path == "[stack]" && prefix(reader, maps, options[i].string, "--cpu-abilist=")) {
            if (cpu != runtime.count) return note("VM options unavailable", "CPU ABI option is not unique.",
                copy::VmOptionsUnavailable(), copy::VmOptionsDetailCpuAbiNotUnique(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
            cpu = i;
        }
    }
    const bool content_verified = cpu != runtime.count;
    if (!content_verified) {
        // NativeTest infers the last CPU-ABI slot from the optional startup
        // arguments even when the stack string has been reused. Reproduce the
        // pointer-only observation, not a semantic claim about stale content.
        cpu = runtime.count - 1;
        auto on_stack = [&](uintptr_t ptr) {
            const auto* map = containing(maps, ptr, 1);
            return map && map->path == "[stack]";
        };
        if (!on_stack(options[cpu].string)) {
            if (!cpu) return note("VM options unavailable", "No candidate CPU ABI slot.",
                copy::VmOptionsUnavailable(), copy::VmOptionsDetailNoCpuSlot(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
            --cpu;
        }
        for (const char* property : {"persist.debug.dalvik.vm.core_platform_api_policy", "dalvik.vm.zygote.max-boot-retry"}) {
            char value[PROP_VALUE_MAX]{};
            if (__system_property_get(property, value) > 0) {
                if (!cpu) return note("VM options unavailable", "Legacy tail candidate exceeds vector bounds.",
                    copy::VmOptionsUnavailable(), copy::VmOptionsDetailTailExceedsBounds(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
                --cpu;
            }
        }
        if (!cpu || !on_stack(options[cpu].string) || !on_stack(options[cpu - 1].string)) {
            return note("VM options unavailable", "Startup string is stale and legacy tail addresses are not both on the main stack.",
                copy::VmOptionsUnavailable(), copy::VmOptionsDetailTailNotOnStack(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
        }
    }
    if (!cpu) return note("VM options unavailable", "No preceding option for CPU ABI slot.",
        copy::VmOptionsUnavailable(), copy::VmOptionsDetailNoPrecedingOption(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    RuntimePrefix second{};
    std::array<Option, 2> tail{};
    if (!reader.read(address, sizeof(second), reinterpret_cast<uint8_t*>(&second)) ||
        second.storage != runtime.storage || second.count != runtime.count || second.item_size != runtime.item_size ||
        !reader.read(data_address(runtime.storage) + (cpu - 1) * sizeof(Option), sizeof(tail), reinterpret_cast<uint8_t*>(tail.data())) ||
        tail[0].string != options[cpu - 1].string || tail[1].string != options[cpu].string) {
        return note("VM options unavailable", "Option vector changed during sampling.",
            copy::VmOptionsUnavailable(), copy::VmOptionsDetailVectorChanged(), FindingSeverity::kLow, FindingCoverage::kIncomplete);
    }
    const auto previous = options[cpu - 1].string, abi = options[cpu].string;
    const auto* a = containing(maps, previous, 1);
    const auto* b = containing(maps, abi, 1);
    const bool bridge = a && a == b && prefix(reader, maps, previous, "-XX:NativeBridge=");
    const bool delta = previous >= abi && previous - abi == 0x70;
    if (delta) {
        // NativeTest FindNativeBridge sets injection bit 4 on this exact
        // private startup-pointer predicate, irrespective of bridge contents.
        // Here the vector and both candidate slots were validated first.
        return note("NativeTest NativeBridge VM pointer delta positive",
            std::string("Validated AndroidRuntime option vector; adjacent startup pointers differ by 0x70. ") +
            (content_verified ? "CPU ABI string independently identified." : "CPU ABI slot inferred from the legacy tail; contents were not verified.") +
            " This is the original NativeTest positive predicate, not proof of injection.",
            copy::VmOptionsNativebridgeDeltaPositive(),
            content_verified ? copy::VmOptionsDetailDeltaVerified() : copy::VmOptionsDetailDeltaInferred(),
            FindingSeverity::kHigh);
    }
    return note("VM options observation", std::string(content_verified ? "Validated CPU ABI option; preceding NativeBridge prefix=" : "Inferred legacy tail only (startup contents not verified); preceding NativeBridge prefix=") +
        (bridge ? "present" : "not observed") + "; option vector count=" + std::to_string(runtime.count) + "; legacy pointer delta match=" + (delta ? "yes" : "no") +
        ". AOSP allows native translation and compiler stack layout is not an integrity contract.",
        copy::VmOptionsObservation(),
        copy::VmOptionsDetailObservation(
            content_verified ? copy::VmOptionsPrefixCpuAbiValidated() : copy::VmOptionsPrefixLegacyTailInferred(),
            bridge ? copy::TokenPresent() : copy::TokenNotObserved(), std::to_string(runtime.count),
            delta ? copy::TokenYes() : copy::TokenNo()));
#else
    (void)maps;
    return note("VM options unsupported ABI", "Private layout observation requires 64-bit Android.",
        copy::VmOptionsUnsupportedAbi(), copy::VmOptionsDetailUnsupportedAbi(), FindingSeverity::kLow, FindingCoverage::kNotApplicable);
#endif
}
} // namespace duckdetector::memory
