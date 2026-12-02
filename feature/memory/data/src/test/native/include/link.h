// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstddef>
#include <cstdint>

// A deterministic empty loader inventory for host-only maps/loader comparisons.
using Elf64_Half = uint16_t;
struct Elf64_Phdr {
    uint32_t p_type = 0;
    uintptr_t p_vaddr = 0;
    uintptr_t p_memsz = 0;
    uint32_t p_flags = 0;
    uintptr_t p_offset = 0;
    uintptr_t p_filesz = 0;
};
#define ElfW(type) Elf64_##type
constexpr uint32_t PT_LOAD = 1;
constexpr uint32_t PT_GNU_RELRO = 0x6474e552U;
constexpr uint32_t PF_X = 1U;
struct dl_phdr_info {
    uintptr_t dlpi_addr = 0;
    const char *dlpi_name = nullptr;
    const Elf64_Phdr *dlpi_phdr = nullptr;
    Elf64_Half dlpi_phnum = 0;
};
extern "C" int dl_iterate_phdr(int (*callback)(dl_phdr_info *, size_t, void *), void *data);
