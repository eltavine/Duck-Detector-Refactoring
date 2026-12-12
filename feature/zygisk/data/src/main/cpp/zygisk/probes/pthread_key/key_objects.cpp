// SPDX-License-Identifier: Apache-2.0
#include "zygisk/probes/pthread_key/key_objects.h"

#include <cctype>
#include <cstring>
#include <elf.h>
#include <limits>
#include <string_view>

namespace duckdetector::zygisk::pthread_key {
    namespace {
#if UINTPTR_MAX == UINT64_MAX
        using Header = Elf64_Ehdr;
        using Section = Elf64_Shdr;
        using Symbol = Elf64_Sym;
        constexpr uint8_t kClass = ELFCLASS64;
#else
        using Header = Elf32_Ehdr;
        using Section = Elf32_Shdr;
        using Symbol = Elf32_Sym;
        constexpr uint8_t kClass = ELFCLASS32;
#endif
#if defined(__aarch64__)
        constexpr uint16_t kMachine = EM_AARCH64;
#elif defined(__arm__)
        constexpr uint16_t kMachine = EM_ARM;
#elif defined(__x86_64__)
        constexpr uint16_t kMachine = EM_X86_64;
#elif defined(__i386__)
        constexpr uint16_t kMachine = EM_386;
#else
        constexpr uint16_t kMachine = EM_NONE;
#endif

        constexpr size_t kExpectedKeyMapBytes = kBionicPthreadKeyCount * 2 * sizeof(uintptr_t);

        bool range(const uint64_t offset, const uint64_t count, const size_t size) {
            return offset <= size && count <= size - offset;
        }

        template<typename T>
        bool take(const std::vector<uint8_t> &image, const uint64_t offset, T &value) {
            if (!range(offset, sizeof(T), image.size())) return false;
            std::memcpy(&value, image.data() + offset, sizeof(T));
            return true;
        }

        bool is_key_map_symbol(const std::string_view name) {
            if (name == "_ZL7key_map") return true;
            // ThinLTO cross-module internalization appends ".llvm.<hash>" to file-static symbols.
            constexpr std::string_view prefix = "_ZL7key_map.llvm.";
            if (name.size() <= prefix.size() || name.substr(0, prefix.size()) != prefix) {
                return false;
            }
            for (const char ch : name.substr(prefix.size())) {
                if (!std::isxdigit(static_cast<unsigned char>(ch))) return false;
            }
            return true;
        }

        bool resolve_address(
                const Symbol &symbol,
                const Section &section,
                const uintptr_t bias,
                uintptr_t &out
        ) {
            if ((section.sh_flags & (SHF_ALLOC | SHF_WRITE)) != (SHF_ALLOC | SHF_WRITE) ||
                symbol.st_value < section.sh_addr || symbol.st_size == 0 ||
                !range(symbol.st_value - section.sh_addr, symbol.st_size, section.sh_size) ||
                symbol.st_value > std::numeric_limits<uintptr_t>::max() - bias ||
                symbol.st_size > std::numeric_limits<uintptr_t>::max() - bias - symbol.st_value) {
                return false;
            }
            out = bias + symbol.st_value;
            return true;
        }
    }  // namespace

    KeyMapObject locate_key_map(const std::vector<uint8_t> &image, const uintptr_t load_bias) {
        KeyMapObject out;
        Header header{};
        if (!take(image, 0, header) || std::memcmp(header.e_ident, ELFMAG, SELFMAG) != 0 ||
            header.e_ident[EI_CLASS] != kClass || header.e_ident[EI_DATA] != ELFDATA2LSB ||
            header.e_ident[EI_VERSION] != EV_CURRENT || header.e_type != ET_DYN ||
            header.e_machine != kMachine || header.e_version != EV_CURRENT ||
            header.e_ehsize != sizeof(Header)) {
            out.state = ObjectState::kMalformed;
            return out;
        }
        // No guessed offsets or compressed debug fallbacks: stripped images stay unsupported.
        if (header.e_shnum == 0) return out;
        if (header.e_shentsize != sizeof(Section) ||
            !range(header.e_shoff, uint64_t(header.e_shnum) * sizeof(Section), image.size())) {
            out.state = ObjectState::kMalformed;
            return out;
        }

        uintptr_t found_address = 0;
        size_t found_size = 0;
        bool conflict = false;

        for (size_t si = 0; si < header.e_shnum; ++si) {
            Section table{};
            take(image, header.e_shoff + si * sizeof(Section), table);
            if (table.sh_type != SHT_SYMTAB) continue;
            Section strings{};
            if (table.sh_link >= header.e_shnum || table.sh_entsize != sizeof(Symbol) ||
                table.sh_size % sizeof(Symbol) != 0 ||
                !range(table.sh_offset, table.sh_size, image.size()) ||
                !take(image, header.e_shoff + table.sh_link * sizeof(Section), strings) ||
                strings.sh_type != SHT_STRTAB ||
                !range(strings.sh_offset, strings.sh_size, image.size())) {
                out.state = ObjectState::kMalformed;
                return out;
            }
            for (size_t pos = 0; pos < table.sh_size; pos += sizeof(Symbol)) {
                Symbol symbol{};
                take(image, table.sh_offset + pos, symbol);
                if (ELF32_ST_TYPE(symbol.st_info) != STT_OBJECT ||
                    symbol.st_shndx == SHN_UNDEF || symbol.st_shndx >= header.e_shnum) {
                    continue;
                }
                if (symbol.st_name >= strings.sh_size) {
                    out.state = ObjectState::kMalformed;
                    return out;
                }
                const char *start = reinterpret_cast<const char *>(
                        image.data() + strings.sh_offset + symbol.st_name);
                const auto *end = static_cast<const char *>(
                        std::memchr(start, 0, strings.sh_size - symbol.st_name));
                if (end == nullptr) {
                    out.state = ObjectState::kMalformed;
                    return out;
                }
                const std::string_view name(start, static_cast<size_t>(end - start));
                if (!is_key_map_symbol(name)) continue;

                Section section{};
                uintptr_t value = 0;
                take(image, header.e_shoff + symbol.st_shndx * sizeof(Section), section);
                if (!resolve_address(symbol, section, load_bias, value)) {
                    out.state = ObjectState::kMalformed;
                    return out;
                }
                // Unreviewed table dimensions fail closed as unsupported rather than misreading.
                if (symbol.st_size != kExpectedKeyMapBytes) continue;
                if (found_address != 0 && found_address != value) {
                    conflict = true;
                }
                found_address = value;
                found_size = symbol.st_size;
            }
        }

        if (conflict) {
            out.state = ObjectState::kMalformed;
        } else if (found_address != 0) {
            if (found_address % alignof(uintptr_t) != 0) {
                out.state = ObjectState::kMalformed;
            } else {
                out.state = ObjectState::kFound;
                out.address = found_address;
                out.size = found_size;
            }
        }
        return out;
    }

}  // namespace duckdetector::zygisk::pthread_key
