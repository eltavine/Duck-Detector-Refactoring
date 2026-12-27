# Memory evidence record

Status: reviewed

The Memory detector asks whether this process's own code and mappings show signs of in-process hooking or injected code. Findings describe this process only.

## Signals

### JNI invocation and native interface tables

- Observable signal: the current JavaVM and thread-local JNIEnv table mappings, their write permissions, function target categories, resolved counts and up to six atypical indices per table.
- Producing subsystem: ART, the JNI ABI and process VMAs.
- Mechanism: read both tables twice through the existing pipe reader and re-read their owning pointers. Use the NDK offsets from DestroyJavaVM through AttachCurrentThreadAsDaemon (5) and GetVersion through GetObjectRefType (229). Skip reserved entries. Compare AArch64 data addresses with maps after removing the allocation tag for lookup only.
- References: [JNI design](https://docs.oracle.com/en/java/javase/21/docs/specs/jni/design.html), [functions](https://docs.oracle.com/en/java/javase/21/docs/specs/jni/functions.html), [invocation](https://docs.oracle.com/en/java/javase/21/docs/specs/jni/invocation.html), [CheckJNI](https://developer.android.com/ndk/guides/jni-tips), art/runtime/jni/{jni_internal,java_vm_ext,jni_env_ext,check_jni}.cc and art/openjdkjvmti/ti_jni.cc (android-10.0.0_r1, android-14.0.0_r1, android-16.0.0_r2). Bionic libc/bionic/malloc_tagged_pointers.h and kernel/common android15-6.6 arch/arm64/include/asm/memory.h, fs/pipe.c and fs/proc/task_mmu.c.
- Applicability: JNI 1.6 prefix on the four supported Android ABIs. Only the calling thread's environment is sampled.
- Visibility limits: procfs and table reads are not atomic. Split mappings, unreadable pointers, movement, missing targets or short reads limit coverage. A path is a mapping label, not an authenticated owner.
- Result states: observed, partial, unavailable or review. A stable app-path, anonymous or non-executable dispatch target merits review. The observation is independent of loader visibility.
- Interpretation: CheckJNI and JVMTI can legitimately replace dispatch tables. Writable pages, a vendor mapping or an unfamiliar table alone do not identify a hook. A matching path cannot exclude modified code.
- Validation: run `python3 feature/memory/data/src/test/python/test_jni_table_host_native.py` for origin, boundary, null and split-table fixtures with UBSan. On the API 36 ARM64 emulator the JNI scan resolved 5/5 and 229/229 twice. No modified-runtime device baseline was measured.

### Procfs zero-length read timing

- Observable signal: the median per-call difference between paired batches of
  zero-length reads from this process's maps and status descriptors. The native
  arm64 probe uses 48 warm-up pairs and 192 retained AB/BA pairs of 64 reads.
- Producing subsystem: VFS/procfs and the seq_file read path.
- References: ACK android13-5.15
  `32477eb3fa085993d5cfa50fb9ec6a6d18186a35`
  [maps operations](https://android.googlesource.com/kernel/common/+/32477eb3fa085993d5cfa50fb9ec6a6d18186a35/fs/proc/task_mmu.c#371)
  and [status operations](https://android.googlesource.com/kernel/common/+/32477eb3fa085993d5cfa50fb9ec6a6d18186a35/fs/proc/base.c#826)
  both reach [seq_read_iter](https://android.googlesource.com/kernel/common/+/32477eb3fa085993d5cfa50fb9ec6a6d18186a35/fs/seq_file.c#179),
  which returns for zero count before seq locking or VMA iteration.
- Mechanism: a wrapper doing selective state/lock/probe work before that return
  can add measurable cost compared with the status control.
- Threshold: 800 ns/read is an empirical cutoff, not an Android timing guarantee.
  Duck measures the within-state paired median; it does not measure an ON/OFF
  increment by switching modules.
- Applicability: arm64 only. Memory owns the collector and its finding. One
  joined native worker pins only itself to an allowed CPU and uses
  CLOCK_MONOTONIC_RAW; descriptors close and the pinned thread exits before the
  result returns. Non-arm64 ABIs report not applicable for this timing profile.
  All read results, clock/CPU errors, affinity changes and the 250 ms cooperative
  sampling budget are checked. The budget cannot interrupt a blocked syscall.
- Interpretation: a complete paired median >=800 ns/read is MEDIUM / Review,
  rendered as yellow WARNING in the UI. Higher-severity findings retain priority
  in the Maps method and card summary. Below the cutoff is a LOW observation.
  Collection failures are LOW with incomplete coverage. Timing alone never sets
  an injection/root flag or triggers fail-stop. Existing mapping and code-integrity
  verdicts keep their meanings.
- Result states: cutoff exceeded, below cutoff, unavailable/incomplete, unsupported ABI.
- Visibility limits: OEM instrumentation, other hooks, scheduling, CPU frequency and thermal
  effects can alter the difference. Common overhead on both arms can cancel out.
  Filtering that adds no cost to zero-length reads can remain unobserved;
  this probe does not cover all filtering implementations or certify their absence.

### Mappings absent from the proc maps view

- Observable signal: an address range absent from three complete `/proc/self/maps`
  snapshots is located by per-page `mincore` or `MAP_FIXED_NOREPLACE` collisions
  and passes repeated full-range `mincore`. NOREPLACE collisions are rechecked
  when supported; a mincore-discovered candidate does not require NOREPLACE to
  be available. Self `process_vm_readv` records requested/returned byte
  counts, read errors, a structurally plausible ELF header, and bounded,
  NUL-terminated Zygisk entry-string observations. None establish `VM_EXEC`.
- Producing subsystem: ACK android13-5.15 VMA management and procfs presentation.
  [`mm/mmap.c:do_mmap`](https://android.googlesource.com/kernel/common/+/32477eb3fa085993d5cfa50fb9ec6a6d18186a35/mm/mmap.c#1467)
  returns `EEXIST` when `find_vma_intersection` finds any overlap, before inserting
  the new VMA. [`mm/mincore.c:do_mincore`](https://android.googlesource.com/kernel/common/+/32477eb3fa085993d5cfa50fb9ec6a6d18186a35/mm/mincore.c#185)
  uses `find_vma(current->mm, addr)` and returns `ENOMEM` for holes. Success only
  establishes mapping coverage; residency bits can be restricted or stale.
  [`fs/proc/task_mmu.c:show_map_vma`](https://android.googlesource.com/kernel/common/+/32477eb3fa085993d5cfa50fb9ec6a6d18186a35/fs/proc/task_mmu.c#273)
  produces the textual maps view. These are different observation paths into the
  same VMA state, not independent evidence of root or of a particular hook engine.
- References: self reads follow
  [`mm/process_vm_access.c`](https://android.googlesource.com/kernel/common/+/32477eb3fa085993d5cfa50fb9ec6a6d18186a35/mm/process_vm_access.c#202)
  through `mm_access` and `pin_user_pages_remote`. In
  [`kernel/fork.c:mm_access`](https://android.googlesource.com/kernel/common/+/32477eb3fa085993d5cfa50fb9ec6a6d18186a35/kernel/fork.c#1383),
  the same `mm` skips the cross-process ptrace check; seccomp and OEM restrictions
  can still limit access. No ptrace attach, dumpability change or `/proc/self/mem`
  read is used. Short reads never authorize examining the unread buffer tail.
- Applicability: Android API 29+, using the actual page size (4–64 KiB), with
  runtime calibration of both occupied and freed owned pages. NOREPLACE must
  return `EEXIST` on the owned page and the exact requested address on the freed
  page. The occupied/freed mincore calibration is separate: older kernels that
  ignore NOREPLACE still run mincore discovery and report incomplete mmap coverage.
  Android 14 Bionic
  [`SYSCALLS.TXT`](https://android.googlesource.com/platform/bionic/+/android-14.0.0_r1/libc/SYSCALLS.TXT)
  supplies `mincore` and `process_vm_readv` on all supported ABIs;
  [`mmap.cpp`](https://android.googlesource.com/platform/bionic/+/android-14.0.0_r1/libc/bionic/mmap.cpp)
  limits 32-bit requests to `PTRDIFF_MAX`, so larger gaps are split first.
- Mechanism: `maps_gap_*` belongs to Memory and uses the existing
  disposable native child supervisor (1 s run / 250 ms reap deadlines). ACK
  [`dup_mmap`](https://android.googlesource.com/kernel/common/+/32477eb3fa085993d5cfa50fb9ec6a6d18186a35/kernel/fork.c#538)
  duplicates VMAs under the parent mm lock. The child uses preallocated storage,
  no heap allocation or stdio, and no Java/JNI callback. Temporary `PROT_NONE`
  reservations are released immediately at the actual returned address. Never
  pass `MAP_FIXED`, touch reservation contents, or reserve the app's own gaps.
  Both locators run with separate budgets against the same initial snapshot.
  Mincore walks every page of gaps up to 16 MiB and the first/last 8 MiB of larger
  gaps. NOREPLACE collision bisection also searches their interiors; it does not
  depend on COW. Overlapping candidates are merged into one ordered inventory,
  retaining discovery-source flags. Both share maps revalidation, content reads
  and severity rules; their observations are not counted as independent findings.
- Visibility limits: scan gaps from 64 KiB through the last visible user mapping,
  excluding the x86_64 high-half vsyscall entry. Do not infer a fixed Arm VA width.
  Mincore discovery has a 262,144-page / 200 ms budget; NOREPLACE discovery has a
  separate 16,384-request / 200 ms budget. Report each locator's work, calibration
  and exhaustion separately. At most 64 candidate ranges of 16 MiB each are
  retained. Content reads are capped at 4 MiB per range and 16 MiB
  total. Snapshot parsing rejects malformed, unordered, truncated or excessive
  input (16,384 entries / 8 MiB). Maps errors, calibration failure, unexpected
  returned addresses, other mmap/mincore errors, cleanup errors, budget exhaustion
  and child failure are explicit incomplete/unavailable observations, never clean.
  Low/tail addresses outside the stated bounds, `MADV_DONTFORK`, mappings created
  after fork, and filters targeting only the parent PID are outside coverage.
  The middle of a large gap is outside mincore's coverage; when NOREPLACE is
  unavailable, a negative edge scan cannot clear that middle interval.
  Parent mapping churn does not change the child's VMA tree; repeated snapshots
  still reject candidates that become visible. Fork hooks or a kernel falsifying
  every observation path can defeat the probe. Candidate byte contents can change
  through shared mappings even when the child's VMA layout is stable.
- Result states: no mismatch observed within the stated scan bounds, repeated
  maps/VMA disagreement, incomplete coverage, unsupported calibration, unavailable
  child/probe, readable/partially readable/unreadable candidate content.
- Interpretation: a candidate surviving all three maps snapshots and repeated
  full-range mincore checks is `HIGH` / Danger only when both probe calibrations
  passed and its NOREPLACE recheck confirmed a collision, with successful probe
  cleanup. The [ACK maps guarantee](https://android.googlesource.com/kernel/common/+/32477eb3fa085993d5cfa50fb9ec6a6d18186a35/Documentation/filesystems/proc.rst#569)
  requires an address mapped throughout a maps walk to appear in its output.
  High describes the corroborated VMA visibility mismatch. A candidate without
  both calibrated confirmations remains `MEDIUM` / Review; coverage limitations
  elsewhere do not erase a confirmed candidate. Readability, ELF headers and
  entry strings are supporting content observations, not prerequisites or proof
  of executable injection/library identity. High enters the existing native
  fail-stop gate when enabled, before JNI returns; the disabled switch still
  suppresses termination. Kotlin mirrors High/Review in the existing Maps method.

### Symbol resolution and entry prologues

- Observable signal: where dlsym resolves sensitive libc and linker symbols, the first bytes at those entry points, where a direct branch there lands, and whether a loaded ELF object's `PT_GNU_RELRO` segment was replaced in-place by an unnamed anonymous VMA while its displaced file-backed VMA remains stashed outside all `dl_iterate_phdr` `PT_LOAD` ranges.
- Producing subsystem: the dynamic linker, kernel VMA management (`mremap`/`mmap`), and the mapped ELF images in this process.
- Mechanism: a PLT or GOT hook resolves the symbol outside its module or overwrites `.got` slots inside a caller library's `PT_GNU_RELRO` segment. To avoid creating `Private_Dirty` pages on file-backed RELRO mappings in `/proc/self/smaps`, PLT hook engines such as BreZygisk/ReZygisk `plti` (`plti_internal_set_got_entry` / `plti_deinit`) and `LSPlt` relocate the original file-backed RELRO VMA elsewhere via `mremap(..., MREMAP_FIXED | MREMAP_MAYMOVE, backup_addr)` (preserving device, inode and file offset, with `r--p` or `---p` protection) and map an unnamed private anonymous `r--p` VMA over the live `PT_GNU_RELRO` range. An inline hook replaces the prologue with a branch or a load-and-branch trampoline that hands execution to code outside the module's image. libdl's entry points that pass the loader no caller address, dlclose among the targets, only forward to the loader's weak __loader_* symbols. Clang tail-calls those on x86_64, so the entry is a jmp into libdl's own PLT; AArch64 never tail-calls an extern_weak callee, so there the same forwarders keep a frame and a bl.
- References: kernel/common Documentation/filesystems/proc.rst for /proc/self/maps and `mm/mremap.c` (`mremap` VMA relocation preserving `vm_file` and `vm_pgoff`); bionic `linker/linker_phdr.cpp` (`ElfReader::LoadSegments`, `phdr_table_protect_gnu_relro`, `remap_memtag_globals_segments`, `ElfReader::UseRelroSection`) and `linker/linker_namespaces.h` for the loader's namespaces; bionic libdl/libdl.cpp for the forwarders; LLVM lib/Target/AArch64/AArch64ISelLowering.cpp, whose isEligibleForTailCallOptimization refuses extern_weak callees under the AAELF64 rule for calls to undefined weak functions; `rrr333nnn333/BreZygisk` (`c7faf07`, `loader/src/external/plti/src/plti.c`) and `LSPosed/LSPlt` as modified-environment references. Discovery only for the prologue byte patterns, which are the probe's instruction heuristics.
- Applicability: resolution and `PT_GNU_RELRO` stashed-VMA checks on every ABI; entry byte checks only on arm64 and x86_64.
- Visibility limits: dlopen(nullptr) can fail; other ABIs report the entry check as unsupported. Requiring both an unnamed anonymous `r--p` replacement inside `PT_GNU_RELRO` and a displaced non-executable VMA of the exact same `(dev_major, dev_minor, inode)` bounded within `[load_file_offset_start, load_file_offset_end]` outside all `dl_iterate_phdr` `PT_LOAD` spans (revalidated across a post-walk `/proc/self/maps` snapshot) excludes Bionic ARM MTE `memtag_globals` anonymous remaps, 16 KiB app-compat remaps, WebView shared RELRO (`ashmem`/`memfd`), multi-namespace loads, and whole-file symbol `mmap`s (`offset == 0`). PLT hook engines that restore or `munmap` the displaced backup VMA are not observable through this signal. A direct branch that lands in executable code of the image holding the entry, the run of adjacent mappings of one system file, reads as a forwarder, so a hook that relays through a cave inside that image is not seen here; writing the cave makes a private copy of its page, which the mappings signal below reports as privately copied system code.
- Result states: mismatch, hook-like, jump entry, clean, unavailable, unsupported ABI.
- Interpretation: an escaped symbol, a remapped `PT_GNU_RELRO` segment paired with its stashed file-backed VMA, or a branch prologue that leaves its image is danger; a trampoline-style entry alone is review; an entry that branches within its own system image is clean.

### Mappings, file-backed code and loader visibility

- Observable signal: writable or anonymous executable mappings, privately copied executable system pages and whether their bytes still match the file, shared-dirty or swapped executable system pages, executable memfd, ashmem, deleted libraries or /dev/zero, modules visible to maps but not to dl_iterate_phdr, and a remapped or unusually based [vdso].
- Producing subsystem: the kernel's view of this process's address space.
- Mechanism: injected code usually needs anonymous or writable executable memory or hides its loader entry, and code patched in place turns each page it writes into a private copy. A read can make the same private copy without changing it, so the detector compares the copied page's bytes with the file.
- References: kernel/common Documentation/filesystems/proc.rst (maps and smaps fields such as Private_Dirty, Swap and Anonymous, which in a MAP_PRIVATE file mapping counts the pages replaced by private copies, and the [vdso] mapping); kernel/common Documentation/admin-guide/mm/pagemap.rst (pagemap bit 63 present, bit 62 swapped and bit 61 file-page or shared-anon, and that only CAP_SYS_ADMIN reveals the frame number, not these flags); kernel/common ASB-2021-05-05_4.19-stable fs/proc/task_mmu.c and mm/gup.c (seq_print_vma_name pins the page holding each anonymous VMA name with get_user_pages_remote, and should_force_cow_break, the CVE-2020-29374 workaround, turns every pinning lookup on a MAP_PRIVATE mapping into a write fault, which copies a file page; pagemap_read walks the page tables without pinning); chromium build/config/compiler/BUILD.gn and partition_alloc page_allocator_internals_posix.cc (Android builds link with --no-rosegment, which keeps .rodata in the executable segment, and PartitionAlloc names its anonymous mappings with .rodata literals); bionic linker/linker_phdr.cpp, linker/linker.cpp and linker/linker_relocate.cpp (the loader maps load segments with their final protection and makes executable ones writable only for text relocations, which it refuses in 64-bit processes and in 32-bit apps targeting API 23 or later); kernel/common arch/arm64/kernel/vdso.c and arch/arm64/include/asm/elf.h (AArch64 processes always get a vDSO and AT_SYSINFO_EHDR, 32-bit processes only with CONFIG_COMPAT_VDSO); bionic libc/bionic/vdso.cpp (no AT_SYSINFO_EHDR means no vDSO).
- Applicability: every ABI and release; the [vdso] checks need a vDSO, which the kernel does not map for 32-bit processes on arm64 kernels without CONFIG_COMPAT_VDSO, on arm kernels without CONFIG_VDSO, or on x86 kernels with it disabled.
- Visibility limits: ART's JIT legitimately creates anonymous executable code; the repository removes that known case. For a privately copied page of an executable system mapping the detector reads the page through a pipe, whose write pins nothing, and compares it with the file at the mapping's offset, after confirming through the mapping's device and inode that the path still names the mapped file; process_vm_readv and /proc/self/mem are avoided because on kernels with the forced COW break they would copy the very page they read. A copy equal to the file is benign, but equality only shows the bytes are unchanged now, so a hook installed and then removed still reads as equal, and a page the scan cannot read back, compare, or fit in its budget stays unverified rather than clean. Outside arm64, a process with neither AT_SYSINFO_EHDR nor a [vdso] mapping is taken as one the kernel gave no vDSO, so code that removes both goes unnoticed there.
- Result states: anomaly, review, clean; the [vdso] checks also report when the kernel mapped no vDSO.
- Interpretation: writable executable code, anonymous executable mappings outside ART, shared-dirty system code and a copied system page whose bytes differ from the file are danger; swapped executable pages and a copied system page that could not be compared are review; a copied system page equal to the file is clean. The app maps the WebView library into this process for its mount-view sampler, so this row sees both a tool that patches WebView in every process and the read-triggered copies above, and tells them apart by the copied page's bytes.

### Signal handlers

- Observable signal: the handlers installed for SIGTRAP, SIGBUS, SIGSEGV and SIGILL.
- Producing subsystem: the kernel's per-process signal actions.
- Mechanism: hooking and instrumentation frameworks install handlers that point into anonymous memory.
- References: Discovery only: the handler heuristics follow observed Frida and hook framework behaviour.
- Applicability: every ABI.
- Visibility limits: legitimate crash reporters install handlers too, which is why only suspicious targets count.
- Result states: detected, review, clean.
- Interpretation: handlers in anonymous or loader-suspicious memory are review or danger by target.

### Executable ELF bytes, backing identity and ART cache views

- Observable signal: executable PT_LOAD bytes from the detector image and mapped libc/libart, current device/inode versus maps identity, framework.jar backing identity, JIT cache alias identities and legacy anonymous cache count, and bounded ODEX option-string observations.
- Producing subsystem: the ELF loader, kernel file mappings and ART JIT/dex2oat.
- Mechanism: compare executable bytes to the same mapped regular backing file independently of whether pagemap reports a private copied page. Check file identity and bounds before reading, and recheck mappings before reporting a difference. Inspect ART cache names and backing identities without treating names as a unique cache identifier.
- References: bionic `aa576c5c9`, linker/linker_phdr.cpp and linker/linker.cpp; kernel/common procfs maps/smaps and pagemap documentation referenced above; ART runtime/jit/jit_code_cache.cc; NativeTest-publish checker.cpp (FindModification, FindMemory).
- Applicability: own image on supported mapped file layouts; libc/libart whole executable segment comparison on LP64 only, with a 24 MiB per-image budget; the existing system copied-page check applies independently.
- Visibility limits: execute-only mappings, unreadable or replaced backing files, ELF relocation/layout differences, scan budgets, concurrent mapping changes. ODEX file contents are not necessarily the contents of every mapped VMA; the option prefix is legitimate compiler metadata.
- Result states: matching bytes (no anomaly), differing bytes, unavailable; backing identity mismatch or unavailable, multiple cache instances or unpaired aliases, ODEX option observed or coverage limited.
- Interpretation: a verified executable byte difference or same-device backing inode mismatch independently warrants WARNING. An existing modified-system-copy finding retains DANGER; if the full comparison corroborates that same image, attach its result to the existing finding. ART cache observations, device changes and ODEX observations are supporting information, not root evidence. A failed comparison is not clean. The Android 17 x86_64 ordinary-app fixture reported zero system ELF auxiliary findings; modified-code positive calibration remains outstanding.

### External `process_vm_readv` ELF `.text` CRC and ARM64 cross-segment trampoline jumps

- Observable signal: CRC32 comparison of mapped non-writable executable `PT_LOAD` segments of `libc.so`, `libart.so`, and `linker`/`linker64` against their device/inode-verified on-disk ELF files from both an in-process pipe read and a forked child using `process_vm_readv` (without `PTRACE_ATTACH`), plus ARM64 indirect trampoline branches (`LDR X16/X17 + BR`, `ADR X16/X17 + BR`, `ADRP + ADD + BR`) inside named code segments and direct `B`/`BL` branches restricted to verified `SHF_EXECINSTR` `SHT_PROGBITS` sections of core system ELFs (`libc.so`, `libart.so`, `linker64`/`linker`) whose target lands in an anonymous, `memfd`, or `ashmem` executable mapping outside ART's benign JIT code cache.
- Producing subsystem: Bionic ELF loader (`PT_LOAD` mapping), kernel `mm/process_vm_access.c` (`process_vm_readv`) and Yama `security/yama/yama_lsm.c` (`PR_SET_PTRACER`), and AArch64 instruction encoding.
- Mechanism: inline hook engines such as Dobby, ShadowHook, and LSPlant overwrite instructions inside `libc.so` or `libart.so` executable sections with a direct `B` or an `X16`/`X17` IP0/IP1 register trampoline jumping into an anonymous or `memfd` executable allocation, whereas legitimate cross-DSO calls route through named PLT/GOT stubs. Authorizing a short-lived forked child with `PR_SET_PTRACER` to read parent memory via `process_vm_readv` relies only on `mm_access(task, PTRACE_MODE_ATTACH_REALCREDS)` without calling `PTRACE_ATTACH`, avoiding `SIGSTOP` main-thread freezes, avoiding nonzero `TracerPid` self-triggers against concurrent monitors (`runtime_antidebug_monitor.cpp`, Zygisk `thread_probe.cpp`), and avoiding `PR_SET_DUMPABLE` races. Restricting bare `B`/`BL` decoding to verified on-disk `SHF_EXECINSTR` sections of core system ELFs avoids random 1/32 word collisions inside `.rodata` / constant pools embedded in `--no-rosegment` `PT_LOAD` segments. `maps_anomaly_detector.cpp` retains its original anonymous executable mapping criteria and severities unchanged; ELF `.text` CRC and ARM64 cross-segment jump scans populate dedicated `CodeIntegritySignals` (`INTEGRITY` findings) without mutating `HookSignals` (`inline_hook`, `suspicious_jump`) or altering `GOT_PLT_RESOLUTION` / `ENTRY_PROLOGUE`.
- References: bionic `linker/linker_phdr.cpp` (`ElfReader::LoadSegments`); kernel/common `mm/process_vm_access.c` (`process_vm_readv`), `kernel/ptrace.c` (`__ptrace_may_access`), and `security/yama/yama_lsm.c` (`PR_SET_PTRACER`); Arm Architecture Reference Manual for A-profile architecture (C6.2 `B`, `BL`, `BR`, `LDR` literal, `ADR`, `ADRP`, `ADD` immediate encodings and PCS IP0/IP1 `X16`/`X17` veneer conventions).
- Applicability: ELF `.text` CRC check on all ABIs (intersecting every mapped RX VMA of each target ELF with its executable `PT_LOAD` file ranges so split VMAs such as `madvise(MADV_DONTDUMP)` remain fully covered, and degrading cleanly to the in-process `PipeMemoryReader` CRC view with `external_view_available = false` when non-dumpable release posture, Yama, or SELinux `untrusted_app` denies `process_vm_readv` with `EPERM`/`EACCES`); cross-segment branch decoding on `arm64-v8a` (`__aarch64__`) for named `.so` and linker segments `<= 16 MiB`, with `x86`, `x86_64`, and `armeabi-v7a` reporting an explicit `Unsupported ABI` (`SUPPORT`) state.
- Visibility limits: execute-only (`--xp`) mappings or pipe/descriptor exhaustion that prevents both `PipeMemoryReader` and child `process_vm_readv` from obtaining memory CRCs leave affected segments unverified (`elf_text_unverified_count > 0`) and report `Unavailable` or partial `SUPPORT` coverage rather than counting them as clean; non-dumpable release builds or OEM SELinux policies that block same-UID child `process_vm_readv` restrict verification to the in-process pipe view; on kernels with the forced COW break (CVE-2020-29374), `process_vm_readv` may trigger clean private copies (already classified benign when bytes equal disk); bare `B`/`BL` decoding is skipped when ELF section headers are stripped or unverified, leaving high-specificity `X16`/`X17` trampoline patterns and byte-level CRC active.
- Result states: external verified clean, in-process clean, partial/unverified (`SUPPORT`), external mismatch, CRC mismatch, cross-segment jump hit(s), unsupported ABI (`SUPPORT`), unavailable (`SUPPORT`).
- Interpretation: an external `process_vm_readv` CRC mismatch on a verified non-writable `PT_LOAD` segment is `CRITICAL` (`DANGER`); an in-process CRC mismatch or a verified cross-segment branch into an untrusted anonymous/`memfd`/`ashmem` executable VMA is `HIGH` (`DANGER`). Both surface under the dedicated Code Integrity overview and `INTEGRITY` finding rows while leaving `HookSignals`, `GOT/PLT resolution`, and `Entry prologue` isolated. The companion `MemoryExecutableMapsAuditProbe` inventories `< 256 KiB` anonymous executable regions for telemetry without altering `maps_anomaly_detector.cpp` verdicts.

### Private linker and debugger views

- Observable signal: early soinfo allocator slot order and list consistency, and differences between the debugger link map and the public program-header view.
- Producing subsystem: Bionic dynamic linker.
- Mechanism: validate mapped ELF identity and private symbol sizes, bound private list/page traversal and compare program headers with the public loader view. Independently traverse the debugger link map with consistency checks.
- References: bionic `aa576c5c9`, linker/linker_soinfo.h, linker/linker_block_allocator.h/.cpp, linker/linker_main.cpp, linker/linker_gdb_support.cpp, linker/dlfcn.cpp; NativeTest-publish checker.cpp (FindUnload).
- Applicability: private allocator on supported 64-bit symbol/layout combinations; debugger map where DT_DEBUG and its public ABI are available.
- Visibility limits: stripped symbols, old/private ABI layouts, absent early-library boundaries, concurrent loader changes; both views may omit the same object.
- Result states: validated order, gaps, partial or unavailable, unsupported; debugger list mismatch or unavailable.
- Interpretation: debugger map mismatch warrants WARNING independently of the upstream loader visibility check. Order gaps alone are supporting information (one gap was observed on the Android 17 ordinary-app fixture). Do not infer injection from a gap or missing symbol.

### NativeBridge and child hardware debug state

- Observable signal: NativeBridge Error/Available/Initialized API state, legacy Runtime option-vector pointer distance, and configured ARM64 breakpoint/watchpoint registers in a disposable child.
- Producing subsystem: ART native translation, AndroidRuntime, and kernel arm64 ptrace regsets.
- Mechanism: observe already-loaded NativeBridge state without loading a new bridge. Resolve C-linkage exports first, with legacy C++ names as fallback. On LP64 when ordinary lookup fails, verify the unique loaded ELF, backing inode/device, executable mapping and matching bytes of the three fixed exported read-only functions. Verify the mapped AndroidRuntime getter (including ARM64 BTI) and data slot before reading its vector, normalizing tagged ARM64 data addresses for read-only range checks. Read child regsets without modifying registers or tracing unrelated processes.
- References: art/libnativebridge/native_bridge.cc; frameworks/base `5dc587ee35be`, core/jni/AndroidRuntime.cpp and AndroidRuntime.h, libutils VectorImpl.h; ACK `32477eb3fa`, arch/arm64/kernel/ptrace.c and arch/arm64/include/uapi/asm/ptrace.h; NativeTest-publish checker.cpp (FindNativeBridge, CheckHardwareBreakpoint).
- Applicability: matching runtime symbols/layout and getter encoding on supported 64-bit ABIs; hardware debug observation on ARM64.
- Visibility limits: linker namespace visibility, stale startup buffers, compiler stack layout, unavailable regsets or child tracing permission. The original active hardware-resource experiment is not reproduced.
- Result states: bridge flags observed, partial or unavailable; VM options observed or unavailable; child registers configured, observed, unavailable or unsupported.
- Interpretation: configured child registers are WARNING; API translation/error flags and inferred pointer distance are supporting information. The Android 17 fixture matched the legacy 0x70 distance without confirming NativeBridge string contents. API 34/35 ARM64 and API 37 x86_64 app scans observed all three bridge flags and vector counts of 53/53/49 respectively; startup string contents remain unverified. ARM64 shell fixture read 8 breakpoint/4 watchpoint slots; ordinary ARM64 app-domain calibration remains outstanding. TracerPid is owned by the existing Zygisk probe, not collected again here.

## Installed package path keywords

- Observable signal: framework names in mapping and signal-handler paths.
- Producing subsystem: PackageManager assigns installation directories; ART and the linker expose paths containing those directories.
- Reference: [PackageManagerServiceUtils.getNextCodePath](https://android.googlesource.com/platform/frameworks/base/+/d1b7893669c02d6dc95c75133fa01eedc1d9fec6/services/core/java/com/android/server/pm/PackageManagerServiceUtils.java) creates `/data/app/~~<random>/<package>-<random>` with URL-safe Base64 encodings of 16 random bytes. Older layouts omit the first random directory; adopted storage uses `/mnt/expand/<volume>/app/`.
- Interpretation: those installation tokens carry no framework identity. Keyword classification removes only structurally recognized tokens, retaining package names, library filenames, restricted directories, deleted suffixes and the original evidence path. ART labels embedding the installed path use the same parsing. This is not a package allowlist or an integrity guarantee.
- Regression: issue #400's `com.google.android.webview-EhjSUe61CRiru01kMjxgJw==` contains `Riru` only in its installation token. The APK, ART and VDEX paths must not become suspicious loader candidates on that basis. Real module names such as `libriru.so` still count.
- Anonymous VMA labels are not compared as ELF object filenames, including the shortened `[anon:dalvik-/data/app/~~ZRBshrwX...bview-EhjSUe61CRiru01kMjxgJw==/oat/arm64/base.art]` from the report. [ART MemMap::SetDebugName](https://android.googlesource.com/platform/art/+/refs/heads/main/libartbase/base/mem_map.cc) assigns `dalvik-` debug names through `PR_SET_VMA_ANON_NAME`; [Bionic do_dl_iterate_phdr](https://android.googlesource.com/platform/bionic/+/refs/heads/main/linker/linker.cpp) enumerates linker objects. A label mismatch is not module hiding. Anonymous executable mapping and signal-handler checks remain separate and unchanged.
- Verification: `python3 core/native/src/test/python/test_installed_package_path.py` and `python3 feature/memory/data/src/test/python/test_loader_path_host_native.py`. Host fixtures exercise the production classifier and signal probe with synthetic mappings and an empty loader inventory; they do not reproduce a particular OEM's WebView build.

### Application-specific mapping scope

- The existing identity observation accepts ordinary file-backed executable mappings from system paths and the app installation directory, skips deleted/container/synthetic names, and requires a regular backing file. Same-device inode differences are review observations, not proof of injection.
- The ODEX scan is limited to the application's own sourceDir parent/oat subtree and checks backing identity, size and timestamps around the bounded read. The Android 10 anonymous zygote JIT name heuristic is gated to API 29. Other installation layouts and compiler storage locations may remain outside coverage.
- Executable text comparison explicitly records matched byte counts and revalidates backing-file metadata and mapping identity after each completed mapped portion. Ordinary allocator, NativeBridge and child register observations do not by themselves imply missing coverage; actual collection failures remain support. Legacy probes now carry explicit incomplete/not-applicable coverage independently of finding severity; unsupported ARM64 register checks are not failed checks.

### Continuous AntiDebug watch registration

NativeTest-publish checker.cpp SetupInotifyWatches enables dumpability in release before registering mem watches. ACK android13-5.15 fs/proc/base.c task_dump_owner and fs/notify/inotify/inotify_user.c inotify_find_inode explain why the non-dumpable app can receive EACCES (mem is mode 0600 and becomes root-owned). Retry a denied registration only when the incoming dumpability is 0, and restore the incoming state on all exits. A brief process-wide dumpability window is not atomic against other threads; SELinux can still deny the watch. LSPosed reads its own heap through the shared pipe reader so it does not create a proc mem IN_ACCESS event. Watch/restore failures remain incomplete, and observed access retains its original severity.


### Continuous integrity parity

NativeTest checker.cpp CheckHardwareBreakpoint uses the ACK ARM64 low-bit ctrl encoding (0x24 for a disabled breakpoint, 0x2c for a disabled load watchpoint), six/four slots and a GETREGSET after the attempted SETREGSET. Duck retains bounded disposable children, keeps the two regset arms independent, and distinguishes unsupported/failed observations from clean; nonzero initial registers and ENOSPC remain positive even when later operations fail. The post-write register contents are not pre-existing evidence.

NativeTest integrity.cpp CheckSelfText compares a build-injected CRC32 with memory. Duck independently seals all allocated executable ELF sections after linking (including .text and .plt, with recorded virtual ranges) before stripping, then samples their loaded bytes every second. This excludes non-code ELF metadata and the checksum record itself, unlike the original contiguous prefix, and retains the existing backing-file comparison every five seconds. The one-second hardware and TracerPid schedules remain bounded and unsupported ABIs are explicit. Watch registration covers up to 1024 paths including self, checks proc inode identity, handles IN_IGNORED and overflow with re-registration, and removes exited thread registrations without removing shared descriptors. Access events and positive integrity evidence are retained for the lifetime of the process.


### Shared checksum primitive with independent verification baselines

The build-sealed own-image checksum and the ELF-backing-file CRC both use reflected IEEE CRC32.
They share the bounded streaming CRC implementation in memory/common/crc32.h. This
does **not** merge their evidence: the build-time record is independently sealed
before stripping and sampled by Continuous AntiDebug; the ELF verifier compares
mapped libc/libart/linker PT_LOAD slices against a device/inode-verified file and
retains the child process_vm_readv view. The existing exact byte comparison of
system executable text is kept as a separate non-hash check, so a CRC collision
does not weaken the older byte-for-byte detector. An unavailable sample must
never be interpreted as a negative result from another observer.
