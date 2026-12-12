// SPDX-License-Identifier: Apache-2.0
#include "memory/common/maps_reader.h"
#include "memory/detectors/external_elf_integrity_detector.h"
#include "memory/detectors/inline_jump_detector.h"

#include <cassert>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <string>
#include <vector>
#include "memory/common/crc32.h"
#include "memory/detectors/external_process_crc.h"

using namespace duckdetector::memory;

int main() {
    // Verify both callers use the same IEEE CRC32 primitive, including
    // incremental updates and the build-time raw accumulator convention.
    const std::uint8_t crc_fixture[] = {'1','2','3','4','5','6','7','8','9'};
    const auto raw = crc32::update_raw(crc32::kInitial, crc_fixture, sizeof(crc_fixture));
    assert(crc32::finalize(raw) == 0xcbf43926u);
    const auto first = update_crc32_bytes(0, crc_fixture, 4);
    const auto resumed = update_crc32_bytes(first, crc_fixture + 4, 5);
    assert(resumed == 0xcbf43926u);
    const long raw_pg = ::sysconf(_SC_PAGESIZE);
    assert(raw_pg >= 4096);
    const auto pg = static_cast<size_t>(raw_pg);

    char dir_tmpl[] = "/tmp/duck-elf-integrity-XXXXXX";
    assert(::mkdtemp(dir_tmpl) != nullptr);
    const std::string elf_path = std::string(dir_tmpl) + "/libc.so";

    // Build a 3-page ELF image: page 0 holds Ehdr + Phdr, pages 1..2 form an executable PT_LOAD.
    std::vector<std::uint8_t> image(pg * 3U, 0x90U);
    std::memset(image.data(), 0, pg);
    auto *ehdr = reinterpret_cast<ElfW(Ehdr) *>(image.data());
    std::memcpy(ehdr->e_ident, ELFMAG, SELFMAG);
    ehdr->e_ident[EI_CLASS] = sizeof(void *) == 8 ? ELFCLASS64 : ELFCLASS32;
    ehdr->e_ident[EI_DATA] = ELFDATA2LSB;
    ehdr->e_ident[EI_VERSION] = EV_CURRENT;
    ehdr->e_type = ET_DYN;
    ehdr->e_version = EV_CURRENT;
    ehdr->e_ehsize = sizeof(ElfW(Ehdr));
    ehdr->e_phoff = sizeof(ElfW(Ehdr));
    ehdr->e_phentsize = sizeof(ElfW(Phdr));
    ehdr->e_phnum = 1;

    auto *phdr = reinterpret_cast<ElfW(Phdr) *>(image.data() + sizeof(ElfW(Ehdr)));
    phdr->p_type = PT_LOAD;
    phdr->p_flags = PF_R | PF_X;
    phdr->p_offset = pg;
    phdr->p_vaddr = pg;
    phdr->p_paddr = pg;
    phdr->p_filesz = pg * 2U;
    phdr->p_memsz = pg * 2U;
    phdr->p_align = pg;

    const int fd = ::open(elf_path.c_str(), O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0700);
    assert(fd >= 0);
    assert(::write(fd, image.data(), image.size()) == static_cast<ssize_t>(image.size()));
    struct stat file_st{};
    assert(::fstat(fd, &file_st) == 0);

    void *mapped = ::mmap(
            nullptr, pg * 2U, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE, fd,
            static_cast<off_t>(pg));
    ::close(fd);
    assert(mapped != MAP_FAILED);
    auto *bytes = static_cast<std::uint8_t *>(mapped);

    // Container overlayfs reports upperdir block dev in /proc/self/maps vs overlay dev in fstat;
    // normalize st_dev on the test fixture's own VMA entries while keeping real kernel VMA splits.
    auto load_fixture_maps = [&]() {
        auto maps = read_self_maps();
        for (MapEntry &m : maps) {
            if (m.path == elf_path) {
                m.dev_major = major(file_st.st_dev);
                m.dev_minor = minor(file_st.st_dev);
            }
        }
        return maps;
    };

    // 1. Clean 2-page executable PT_LOAD segment -> checked=1, unverified=0, modified=false.
    assert(::mprotect(bytes, pg * 2U, PROT_READ | PROT_EXEC) == 0);
    {
        CodeIntegritySignals signals{};
        const auto maps = load_fixture_maps();
        detect_external_elf_integrity(maps, &signals, /*require_system_path=*/false);
        assert(signals.elf_text_checked_count == 1);
        assert(signals.elf_text_unverified_count == 0);
        assert(!signals.elf_text_modified);

        detect_cross_segment_inline_jumps(maps, &signals);
#if defined(__aarch64__)
        assert(signals.jump_scan_supported);
        assert(signals.jump_scan_available);
#else
        assert(!signals.jump_scan_supported);
        assert(!signals.jump_scan_available);
#endif
    }

    // 2. Patch page 2 and split the executable PT_LOAD into two RX VMAs via MADV_DONTDUMP ->
    //    must still detect the mismatch on the later VMA.
    assert(::mprotect(bytes + pg, pg, PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
    bytes[pg + 16U] ^= 0xFFU;
    assert(::mprotect(bytes + pg, pg, PROT_READ | PROT_EXEC) == 0);
    assert(::madvise(bytes + pg, pg, MADV_DONTDUMP) == 0);
    {
        CodeIntegritySignals signals{};
        const auto maps = load_fixture_maps();
        detect_external_elf_integrity(maps, &signals, /*require_system_path=*/false);
        assert(signals.elf_text_checked_count == 1);
        assert(signals.elf_text_unverified_count == 0);
        assert(signals.elf_text_modified);
        assert(!signals.findings.empty());
        assert(signals.findings.front().section == "INTEGRITY");
    }

    // 3. Restore original byte and leave ONLY 1 free FD slot so read_verified_elf (1 FD) succeeds
    //    while PipeMemoryReader and child pipes (2+ FDs) fail -> checked=0, unverified=1.
    assert(::mprotect(bytes + pg, pg, PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
    bytes[pg + 16U] ^= 0xFFU;
    assert(::mprotect(bytes + pg, pg, PROT_READ | PROT_EXEC) == 0);
    {
        const auto maps = load_fixture_maps();
        struct rlimit orig_lim{};
        assert(::getrlimit(RLIMIT_NOFILE, &orig_lim) == 0);

        int probe_fd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        assert(probe_fd >= 0);
        ::close(probe_fd);
        // Allow probe_fd (1 slot), denying pipe2 (needs 2 slots).
        struct rlimit tight_lim{
                static_cast<rlim_t>(probe_fd + 1),
                orig_lim.rlim_max,
        };
        assert(::setrlimit(RLIMIT_NOFILE, &tight_lim) == 0);

        CodeIntegritySignals signals{};
        detect_external_elf_integrity(maps, &signals, /*require_system_path=*/false);
        assert(::setrlimit(RLIMIT_NOFILE, &orig_lim) == 0);

        assert(signals.elf_text_checked_count == 0);
        assert(signals.elf_text_unverified_count >= 1);
        assert(!signals.elf_text_modified);
        assert(!signals.external_view_available);
    }

    assert(::munmap(mapped, pg * 2U) == 0);
    assert(::unlink(elf_path.c_str()) == 0);
    assert(::rmdir(dir_tmpl) == 0);
    return 0;
}
