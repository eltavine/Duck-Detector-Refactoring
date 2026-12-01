# Memory evidence record

Status: reviewed

The Memory detector asks whether this process's own code and mappings show signs of in-process hooking or injected code. Findings describe this process only.

## Signals

### Symbol resolution and entry prologues

- Observable signal: where dlsym resolves sensitive libc and linker symbols, the first bytes at those entry points, and where a direct branch there lands.
- Producing subsystem: the dynamic linker and the mapped libc and linker images in this process.
- Mechanism: a PLT or GOT hook resolves the symbol outside its module; an inline hook replaces the prologue with a branch or a load-and-branch trampoline that hands execution to code outside the module's image. libdl's entry points that pass the loader no caller address, dlclose among the targets, only forward to the loader's weak __loader_* symbols. Clang tail-calls those on x86_64, so the entry is a jmp into libdl's own PLT; AArch64 never tail-calls an extern_weak callee, so there the same forwarders keep a frame and a bl.
- References: kernel/common Documentation/filesystems/proc.rst for /proc/self/maps; bionic linker/linker_namespaces.h for the loader's namespaces; bionic libdl/libdl.cpp for the forwarders; LLVM lib/Target/AArch64/AArch64ISelLowering.cpp, whose isEligibleForTailCallOptimization refuses extern_weak callees under the AAELF64 rule for calls to undefined weak functions. Discovery only for the prologue byte patterns, which are the probe's instruction heuristics.
- Applicability: resolution checks on every ABI; entry byte checks only on arm64 and x86_64.
- Visibility limits: dlopen(nullptr) can fail; other ABIs report the entry check as unsupported. A direct branch that lands in executable code of the image holding the entry, the run of adjacent mappings of one system file, reads as a forwarder, so a hook that relays through a cave inside that image is not seen here; writing the cave makes a private copy of its page, which the mappings signal below reports as privately copied system code. The GOT slot that a forwarder's PLT entry jumps through is not checked.
- Result states: mismatch, hook-like, jump entry, clean, unavailable, unsupported ABI.
- Interpretation: an escaped symbol, or a branch prologue that leaves its image, is danger; a trampoline-style entry alone is review; an entry that branches within its own system image is clean.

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
