// SPDX-License-Identifier: Apache-2.0
#include "zygisk/probes/pthread_key/key_objects.h"

#include <cassert>
#include <cstring>
#include <elf.h>
#include <limits>
#include <string>

using namespace duckdetector::zygisk::pthread_key;

#if UINTPTR_MAX == UINT64_MAX
using Header = Elf64_Ehdr;
using Section = Elf64_Shdr;
using Symbol = Elf64_Sym;
constexpr int kClass = ELFCLASS64;
#else
using Header = Elf32_Ehdr;
using Section = Elf32_Shdr;
using Symbol = Elf32_Sym;
constexpr int kClass = ELFCLASS32;
#endif
#if defined(__aarch64__)
constexpr int kMachine = EM_AARCH64;
#elif defined(__arm__)
constexpr int kMachine = EM_ARM;
#elif defined(__x86_64__)
constexpr int kMachine = EM_X86_64;
#else
constexpr int kMachine = EM_386;
#endif

constexpr size_t kExpectedBytes = kBionicPthreadKeyCount * 2 * sizeof(uintptr_t);

template<typename T>
void put(std::vector<uint8_t> &out, size_t at, const T &value) {
    assert(at + sizeof(value) <= out.size());
    std::memcpy(out.data() + at, &value, sizeof(value));
}

struct Fixture {
    std::vector<uint8_t> bytes = std::vector<uint8_t>(4096);
    Header header{};
    Section table{}, strings{}, bss{};
    size_t next_symbol = 1, next_string = 1;

    Fixture() {
        std::memcpy(header.e_ident, ELFMAG, SELFMAG);
        header.e_ident[EI_CLASS] = kClass;
        header.e_ident[EI_DATA] = ELFDATA2LSB;
        header.e_ident[EI_VERSION] = EV_CURRENT;
        header.e_type = ET_DYN;
        header.e_machine = kMachine;
        header.e_version = EV_CURRENT;
        header.e_ehsize = sizeof(Header);
        header.e_shoff = 128;
        header.e_shentsize = sizeof(Section);
        header.e_shnum = 4;
        table.sh_type = SHT_SYMTAB;
        table.sh_offset = 512;
        table.sh_entsize = sizeof(Symbol);
        table.sh_link = 2;
        strings.sh_type = SHT_STRTAB;
        strings.sh_offset = 2048;
        strings.sh_size = 1024;
        bss.sh_type = SHT_NOBITS;
        bss.sh_addr = 0x2000;
        bss.sh_size = 0x4000;
        bss.sh_flags = SHF_ALLOC | SHF_WRITE;
    }

    void add(const std::string &name, uintptr_t address, size_t size) {
        Symbol symbol{};
        symbol.st_name = static_cast<decltype(symbol.st_name)>(next_string);
        symbol.st_info = ELF32_ST_INFO(STB_LOCAL, STT_OBJECT);
        symbol.st_shndx = 3;
        symbol.st_value = address;
        symbol.st_size = size;
        put(bytes, table.sh_offset + next_symbol++ * sizeof(Symbol), symbol);
        std::memcpy(bytes.data() + strings.sh_offset + next_string, name.c_str(), name.size() + 1);
        next_string += name.size() + 1;
    }

    std::vector<uint8_t> finish() {
        table.sh_size = next_symbol * sizeof(Symbol);
        put(bytes, 0, header);
        put(bytes, header.e_shoff + sizeof(Section), table);
        put(bytes, header.e_shoff + 2 * sizeof(Section), strings);
        put(bytes, header.e_shoff + 3 * sizeof(Section), bss);
        return bytes;
    }
};

int main() {
    constexpr uintptr_t base = 0x100000;

    Fixture exact;
    exact.add("_ZL7key_map", 0x2000, kExpectedBytes);
    auto good = exact.finish();
    auto res = locate_key_map(good, base);
    assert(res.state == ObjectState::kFound);
    assert(res.address == base + 0x2000 && res.size == kExpectedBytes);

    Fixture thin_lto;
    thin_lto.add("_ZL7key_map.llvm.9876543210abcdef", 0x2100, kExpectedBytes);
    res = locate_key_map(thin_lto.finish(), base);
    assert(res.state == ObjectState::kFound && res.address == base + 0x2100);

    Fixture bad_suffix;
    bad_suffix.add("_ZL7key_map.llvm.nothex", 0x2100, kExpectedBytes);
    assert(locate_key_map(bad_suffix.finish(), base).state == ObjectState::kMissing);

    Fixture wrong_size;
    wrong_size.add("_ZL7key_map", 0x2000, 128 * 2 * sizeof(uintptr_t));
    assert(locate_key_map(wrong_size.finish(), base).state == ObjectState::kMissing);

    Fixture conflict;
    conflict.add("_ZL7key_map", 0x2000, kExpectedBytes);
    conflict.add("_ZL7key_map.llvm.1234", 0x3000, kExpectedBytes);
    assert(locate_key_map(conflict.finish(), base).state == ObjectState::kMalformed);

    Fixture unaligned;
    unaligned.add("_ZL7key_map", 0x2001, kExpectedBytes);
    assert(locate_key_map(unaligned.finish(), base).state == ObjectState::kMalformed);

    Fixture readonly;
    readonly.bss.sh_flags = SHF_ALLOC;
    readonly.add("_ZL7key_map", 0x2000, kExpectedBytes);
    assert(locate_key_map(readonly.finish(), base).state == ObjectState::kMalformed);

    assert(locate_key_map(good, std::numeric_limits<uintptr_t>::max() - 1).state == ObjectState::kMalformed);
    assert(locate_key_map({}, base).state == ObjectState::kMalformed);

    auto bad_class = good;
    bad_class[EI_CLASS] = kClass == ELFCLASS64 ? ELFCLASS32 : ELFCLASS64;
    assert(locate_key_map(bad_class, base).state == ObjectState::kMalformed);

    Fixture stripped;
    stripped.table.sh_type = SHT_DYNSYM;
    assert(locate_key_map(stripped.finish(), base).state == ObjectState::kMissing);
    stripped.header.e_shnum = 0;
    stripped.header.e_shentsize = 0;
    stripped.header.e_shoff = 0;
    put(stripped.bytes, 0, stripped.header);
    assert(locate_key_map(stripped.bytes, base).state == ObjectState::kMissing);

    Fixture corrupt;
    corrupt.add("_ZL7key_map", 0x2000, kExpectedBytes);
    corrupt.strings.sh_offset = corrupt.bytes.size() - 1;
    assert(locate_key_map(corrupt.finish(), base).state == ObjectState::kMalformed);
}
