# SELinux policy capability evidence record

Status: reviewed

The SELinux policy capability asks the loaded policy questions an ordinary app cannot, from carrier processes, for the SELinux and LSPosed detectors: which contexts are valid, which access edges are allowed, and whether the policy was reloaded.

## Signals

### Isolated app-data boundary carrier

- Observable signal: raw fields from a dedicated `isolatedProcess` service (`useAppZygote=false`): UID, `/proc/self/attr/current`, `TracerPid`, the application data directory path, `fstatat` return value and errno, and after a successful stat the raw `/sys/fs/selinux/enforce` state and value.
- Producing subsystem: the isolated app domain's SELinux inode `getattr` check on `app_data_file:dir`, the selinuxfs enforce node, and procfs status/attr.
- Mechanism: the service runs only when `Process.isIsolated()` is true; native collection rejects UIDs outside 90000..99999, traces, and missing paths, then issues a single libc `fstatat(AT_FDCWD, data_dir, &st, 0)` on the service's own `applicationInfo.dataDir` (falling back to `/data/user/<uid/100000>/<packageName>`). The carrier returns raw observations only and never interprets them.
- References: AOSP `private/app.te` (`app_data_file` access excludes `isolated_app_all`), `private/isolated_app_all.te` (open neverallow and fd-only allow), and kernel/common `security/selinux/selinuxfs.c` enforce node. Discovery only for real-device errno and OEM policy variation.
- Applicability: API 29+ devices where the isolated service binds; UID remainder 90000..99999; an isolated context readable by the service.
- Visibility limits: binding uses `bindIsolatedService` with one retry when the service is stopped before connecting; timeout, null Binder, missing context, missing data directory, traces, `ENOENT` and other errno values are carried as explicit states. The service shares the package's manifest and can be stopped by ActivityManager when another process of the package fails to start. The carrier does not verify that the reported UID is an isolated UID beyond the range check; the feature performs the domain check. The synchronous Binder call runs on a dedicated daemon worker; on timeout the binding is unbound and later scans fail fast while an unanswered call remains in flight, instead of occupying shared dispatchers.
- Result states: complete, unsupported, traced, unavailable (raw snapshot with reason); the feature classifies denied, allowed while enforcing, allowed permissive, unsupported, unavailable and inconclusive.
- Interpretation: the capability returns raw observations without a verdict; feature/selinux/EVIDENCE.md defines the only danger condition and its limits. No root privilege, policy modification or persistent state is used.

### Ignored SELinuxFS /access fourth-field scan (xxksu)

- Observable signal: successful `/access` computation on a valid
  self-to-self `process` class triple versus `EINVAL` rejection only
  when an **ignored fourth field** contains `:ksu:` or `:ksu_file:`.
- Producing subsystem: ACK 5.15 `sel_write_access` reads only three
  `sscanf` fields; xxksu scans the whole copied transaction buffer
  before running the parser. Source and real-device ON/OFF evidence:
  `SelinuxHideAttrProbe/docs/SELINUXFS_IGNORED_TAIL_PROBE_2026-11-24.md`.
- Collection: app_zygote parent after existing probes, 4 rounds with
  alternating case order, **fresh O_RDWR FD per query**. Records contain
  full caller identity, SECComp/enforcing, process class, frozen common
  three-field prefix, bytes written, errno, read bytes/error and the
  six-field AV answer. No root API, policy modification or SID transition.
- Consumption: only the feature interprets observations. It requires
  a self-query success, equal-length benign tails and a partial-match
  control with identical AV responses, plus an EINVAL invalid-source
  negative control. A four-round dual-hidden-tail EINVAL split is a
  version-specific anomaly; missing data, denied permissions, malformed
  identity or mixed results must never become positive.
- Scope: App Zygote and SELinuxFS permissions vary across vendor
  policies. The native payload alone does not identify KernelSU, and
  hidden-tail effects share the same SELinux Hide mechanism as other
  SELinuxFS probes.
- Mechanism: native collection submits fresh self-access transactions
  whose first three tokens do not change, and records whether suffixes
  ignored by the stock parser alter the result.
- References: kernel/common security/selinux/selinuxfs.c
  (sel_write_access), and backslashxx KernelSU
  kernel/feature/selinux_hide_arm64.c and kernel/feature/selinux_hide.h
  at 9a02a5c1.
- Applicability: App Zygote parent with app UID, enforcing SELinux,
  seccomp mode 2 and permission to query /sys/fs/selinux/access.
- Visibility limits: a carrier without access permissions or with an
  unsupported policy/class cannot produce trusted observations.
- Result states: raw complete or unavailable; the feature classifies
  positive, no observed split, permission limited and inconclusive outcomes.
- Interpretation: this capability forwards raw observations without
  claiming that a rejected ignored tail proves a recognized type or root.

### SELinuxFS /context embedded-NUL scanner differential (xxksu)

- Observable signal: the same valid App Zygote context is accepted when
  suffixed with NUL and benign bytes, but EINVAL is returned for hidden
  type tokens appended after the first NUL.
- Producing subsystem: the SELinuxFS context transaction dispatcher
  and the xxksu SELinux Hide scanner.
- Mechanism: the native /access collector also issues four alternating
  rounds of fresh FD /context transactions, with the same current
  context before the first NUL and equal-length benign/candidate
  suffixes. It forwards each open/write/read result without deciding
  whether the observed differences imply a scanner mismatch.
- References: kernel/common `fs/libfs.c`,
  `security/selinux/selinuxfs.c` (sel_write_context),
  `security/selinux/ss/services.c`, and backslashxx KernelSU
  `kernel/feature/selinux_hide_arm64.c` and
  `kernel/feature/selinux_hide.h` at 9a02a5c1.
- Applicability: a verified app_zygote preload parent with the app UID,
  SELinux enforcing, seccomp mode 2 and direct /context access.
- Visibility limits: permission failures and stock-parser differences
  can prevent a comparison. Both /access and /context experiments
  observe the same scanner and cannot be counted independently.
- Result states: raw complete or unavailable; the consuming feature
  separately classifies positive, no difference, inconclusive and
  permission-limited outcomes.
- Interpretation: a native error code is raw data, not proof of Root;
  only the feature's exact-length, canonical-reply and repeated-control
  checks can establish the implementation-specific anomaly.

### Context validity

- Observable signal: whether contexts such as u:r:magisk:s0, u:object_r:zygisk_file:s0 or u:object_r:yukizygisk_file:s0 are valid in the loaded policy.
- Producing subsystem: the kernel's SELinux policy, through selinuxfs's context node, class=0 access transactions and controlled attr/current writes.
- Mechanism: writing a context to /sys/fs/selinux/context (with class=0 /sys/fs/selinux/access and controlled /proc/thread-self/attr/current fallbacks) succeeds only for contexts the loaded policy defines, so non-AOSP root-tool domains and custom Zygisk file types are valid only in a policy that added them.
- References: kernel/common security/selinux/selinuxfs.c (sel_write_context; the context node is world readable and writable); system/sepolicy for stock type inventory; [PerformanC/ReZygisk at bfa54ef5](https://github.com/PerformanC/ReZygisk/blob/bfa54ef5bb55a3dfd43c6309db950ef1327a6553/module/src/sepolicy.rule) and [JingMatrix/NeoZygisk at cc0bbba7](https://github.com/JingMatrix/NeoZygisk/blob/cc0bbba7c2e0215b0f3fe1fb27e2ee88ade9e688/module/src/sepolicy.rule) (`type zygisk_file file_type`); [Rouyashiki/YukiZygisk at e97cdde7](https://github.com/Rouyashiki/YukiZygisk/blob/e97cdde746359e0c3ebb407c36538d7d5392e3a3/kernel/feature/policy/sepolicy.rule) (`type yukizygisk_file file_type`).
- Applicability: carriers in app_zygote and dedicated processes; see SelinuxContextValidityCarrierManager.
- Visibility limits: a carrier that cannot start leaves the snapshot unavailable. Frameworks that reuse stock AOSP types such as `zygote_socket` instead of declaring custom SELinux types, or kernels that hide module-added types against a pre-patch backup policy, are not observable through type-validity checks. ActivityManager answers a carrier start failure by stopping every service of the package (frameworks/base ProcessList.handleProcessStart -> forceStopPackageLocked), so helpers other detectors bound in the same scan stop with it. The SELinux and LSPosed detectors therefore share one carrier collection per scan, and once an app zygote carrier has been stopped before it connected, the scan's remaining app zygote carriers are reported unavailable without being started (`:core:platform` AppZygoteStartGate), so the package is stopped once rather than once per carrier.
- Result states: valid, invalid, unavailable.
- Interpretation: consumers decide which valid contexts are evidence.

### Dirty policy oracle

- Observable signal: allowed or denied answers for access edges stock policy denies.
- Producing subsystem: the loaded policy, through libselinux's selinux_check_access and selinuxfs's access node.
- Mechanism: the oracle computes the access vector for an edge; a control edge stock policy allows and one it denies prove the oracle answers truthfully.
- References: kernel/common security/selinux/selinuxfs.c (sel_write_access); system/sepolicy private/app_neverallows.te, public/domain.te (`neverallow { domain -untrusted_app_25 -untrusted_app_27 } file_type:file execmod`, which forbids `zygote -> system_lib_file:file execmod` on CTS-compliant stock policy), and the domain .te files for the expected answers; `rrr333nnn333/BreZygisk` (`c7faf07`) and `PerformanC/ReZygisk` (`bfa54ef5`) `module/src/sepolicy.rule` (`allow zygote system_lib_file file execmod`).
- Applicability: carriers that can resolve selinux_check_access. On Android 10 and 11 the app_zygote carrier detaches the AVC netlink socket libselinux opens for these checks (external/selinux libselinux/src/avc.c) once they finish, because before Android 12 that zygote aborts every fork while its preload leaves a socket other than a named AF_UNIX one open (frameworks/base core/jni/fd_utils.cpp); the answers are unaffected.
- Visibility limits: an oracle that fails a control is untrusted; dirtyPolicyTrusted is the single rule consumers use. The first selinux_check_access makes libselinux map and read the status page, so the oracle runs only when the status page mapping signal below reads intact or unavailable, and is otherwise reported unavailable with the reason.
- Result states: allowed, denied, untrusted, unavailable.
- Interpretation: consumers report trusted answers at their rule's severity and untrusted ones at lower confidence.

### Policy reload and process context

- Observable signal: the policyload counter in /sys/fs/selinux/status, as the status page mapping signal's child read it, compared with the access oracle's sequence number, and this process's /proc/self/attr/current.
- Producing subsystem: selinuxfs's status page and the process's SELinux label.
- Mechanism: a policy reload after boot, as root tools do to inject rules, advances the policyload counter. The carrier never reads the status page itself: on a node whose open handler is hooked, read() makes selinuxfs dereference the bogus page in kernel mode (sel_read_handle_status) and mapping it kills the carrier.
- References: kernel/common security/selinux/selinuxfs.c (status node); kernel/common Documentation/filesystems/proc.rst (attr).
- Applicability: every release.
- Visibility limits: an odd sequence means the status page was mid-update and the read is inconclusive; a status page that was not read leaves the comparison unavailable.
- Result states: consistent, reloaded, status page faulted, inconclusive, unavailable.
- Interpretation: consumers treat a reload as supporting evidence. A faulted status page is reported here too, because it is the page this comparison reads.

### Status page mapping

- Observable signal: whether a disposable child of the app_zygote carrier can open /sys/fs/selinux/status, map one page of it read-only and read its header back.
- Producing subsystem: selinuxfs's status node, whose open handler stores the kernel's status page and whose mmap handler maps it, and the arm64 fault handler that decides how a faulting user read ends.
- Mechanism: stock open stores the status page's struct page in the file's private data and mmap maps it with remap_pfn_range(page_to_pfn(...)), so the read cannot fault. A hook that replaces the open handler and stores anything else makes mmap map a bogus frame, and the first read faults. The reported kill was SIGKILL with SI_KERNEL sent from do_mem_abort, which arm64 4.19 does only for fault classes handled by do_bad, such as an address size fault from a frame beyond the configured physical address range; SIGKILL leaves no tombstone and, with show_unhandled_signals off, no kernel log line. libselinux makes the same open, mmap and read on its first access check (selinux_check_access -> avc_open -> selinux_status_open), so the carrier would take the same kill; the child takes it instead and the carrier records it. The child reports each step to the carrier, the last one just before its first read, so a signal counts as a fault of the page only when it ends a child that had mapped it.
- References: kernel/common security/selinux/selinuxfs.c (sel_open_handle_status, sel_mmap_handle_status, sel_read_handle_status); kernel/common arch/arm64/mm/fault.c (fault_info, do_bad, do_mem_abort) and arch/arm64/kernel/traps.c (show_unhandled_signals); external/selinux libselinux/src/sestatus.c (selinux_status_open), checkAccess.c and avc.c; frameworks/base core/jni/com_android_internal_os_Zygote.cpp (SpecializeCommon resets SIGCHLD, so the carrier reaps its own child during preload). Discovery only for KernelSU Next kernel/feature/selinux_hide.c at a54e4fa4, whose open hook stores page_address() of its fake page; that is how the kill reported in issue 156 was traced.
- Applicability: app_zygote carriers on every release. The KernelSU Next hook applies to processes under seccomp with an app UID, which the carrier and its child are. Which signal ends the read depends on the kernel's memory layout: SIGKILL on the reported arm64 4.19 kernel, possibly SIGBUS or SIGSEGV on another.
- Visibility limits: a bogus frame that happens to be readable memory does not fault, so a hooked node can still read back intact. A child killed before it mapped the page leaves the outcome inconclusive, as do a fork, wait or seccomp failure and a child that has not finished after one second; that child is stopped, and left behind rather than waited for if it has not died 250 ms later.
- Result states: intact, faulted, unavailable (open or mmap failed), inconclusive.
- Interpretation: faulted means the status node gave this app a mapping stock selinuxfs never produces, which the policyload comparison reports as a finding. Only intact or unavailable lets libselinux's access checks run in the carrier, since libselinux falls back to netlink when it cannot map the page; faulted and inconclusive skip them, leaving the dirty policy oracle and the dyntransition self-check unavailable instead of killing the carrier.

### Status mmap ABI conformance

- Observable signal: the status node's accept/reject answers for a two-page shared mapping, a shared mapping at page offset 1, a writable private mapping, and `mprotect(PROT_READ | PROT_WRITE)` on a read-only one-page private baseline.
- Producing subsystem: selinuxfs's `sel_mmap_handle_status`, reached in a disposable child of the app_zygote preload after the status page probe and before libselinux access checks. The reviewed ACK 5.10 and 6.1 implementations reject invalid length/offset with `EIO`, reject `VM_WRITE` with `EPERM`, and clear `VM_MAYWRITE`; `do_mprotect_pkey` rejects adding write permission without `VM_MAYWRITE` with `EACCES`.
- Mechanism: each candidate violates one status handler constraint. The baseline uses `MAP_PRIVATE` because `do_mmap` clears `VM_MAYWRITE` for `O_RDONLY + MAP_SHARED` before entering the handler, which would mask an omitted handler check. A full-page private baseline remains eligible for `remap_pfn_range`; SELinux's `file_map_prot_check` requires file write permission only for shared writable mappings. Other kernel, architecture or policy checks can still reject requests. No granted mapping is dereferenced, and mprotect runs last.
- References: ACK 5.10 at [a3431a2d](https://android.googlesource.com/kernel/common/+/a3431a2d02cd16bb212f7839cfa0934ce2a367ff/security/selinux/selinuxfs.c) and ACK 6.1 at [31addbff](https://android.googlesource.com/kernel/common/+/31addbff5e86095b5ee63a5d6446d7e76000bbc0/security/selinux/selinuxfs.c); ACK 6.1 [mmap.c](https://android.googlesource.com/kernel/common/+/31addbff5e86095b5ee63a5d6446d7e76000bbc0/mm/mmap.c), [mprotect.c](https://android.googlesource.com/kernel/common/+/31addbff5e86095b5ee63a5d6446d7e76000bbc0/mm/mprotect.c), [memory.c](https://android.googlesource.com/kernel/common/+/31addbff5e86095b5ee63a5d6446d7e76000bbc0/mm/memory.c), and [SELinux hooks.c](https://android.googlesource.com/kernel/common/+/31addbff5e86095b5ee63a5d6446d7e76000bbc0/security/selinux/hooks.c). Discovery only: [KernelPatch selinux_hide.c](https://github.com/bmax121/KernelPatch/blob/f36f3d1377004871f8c964f7cd3276712eeba943/kernel/patch/common/selinux_hide.c); no code is copied from that handler.
- Applicability: where the app_zygote carrier can open and map the mounted selinuxfs status node and the device handler retains the reviewed ACK contract. Sizes and offsets use the runtime page size. The host tests exercise 4 KiB and 16 KiB request construction but do not validate a vendor kernel or Android execution.
- Visibility limits: open or baseline-mmap failure is unavailable. An incomplete request set without a reported grant is inconclusive. A reported grant remains a violation if a later syscall, signal, timeout or child-reaping failure prevents completion; the observed request set, unreported requests and failure reason remain available. Errnos are diagnostic notes, not verdict criteria; rejected requests do not establish that the handler is unmodified.
- Result states: violation (including partially evaluated runs with confirmed grants), no violation observed (completed request set), unavailable, inconclusive.
- Validation: `test_status_abi_native.py` injects syscall responses and child outcomes into the production request flow and actual JNI encoder. It checks each missing constraint, request sizes, cleanup, unavailable states and partial positive/negative reports. Actual native output must match the fixtures consumed by Kotlin tests for carrier encoding and later-preload failure round trips. This validates framing and control flow, not Android kernel behavior.
- Interpretation: a grant is evidence that the observed status mapping behavior differs from the reviewed contract. Feature-side classification is in feature/selinux/EVIDENCE.md (Status mmap ABI conformance).

### SID-table registration experiment

- Observable signal: two rounds of four distinct stock app_zygote MLS contexts, their context/current/repeat transaction errors, the carrier, malformed context and malformed attr/current control results, and the live `ss/sidtab_hash_stats` entries before controls, after controls, after context queries, after attr/current writes, after repeats and at an idle read.
- Producing subsystem: SELinux LSM context-to-SID registration and selinuxfs statistics, captured in a disposable child of the app_zygote preload carrier.
- Mechanism: `sel_write_context` canonicalizes through `security_context_to_sid`; a previously absent valid context is inserted into the live policy's SID table. `selinux_setprocattr` checks setcurrent, converts the context, then checks bounded/dyntransition permissions, so a rejected transition can still register the context. A malformed label fails that conversion with EINVAL, so the per-round malformed attr/current control shows that writes pass setcurrent and reach conversion. After it, EACCES for a stock-valid candidate can only come from the dyntransition or ptrace check, both after conversion: the bounded-transition check, which returns EPERM, runs only for multi-threaded callers, and the child is single-threaded. `proc_pid_attr_write` returns EPERM before the LSM hook when the writer is not the opener, so EPERM never counts as an issued and rejected write. The capability collects both paths without interpreting the differences.
- References: [Android SELinux](https://source.android.com/docs/security/features/selinux); ACK android15-6.6 at `783025351c5fb3bcb4591d8fc61cbbd709aa4bcf`, [selinuxfs.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/selinuxfs.c) (`sel_write_context`, `sel_read_sidtab_hash_stats`, transaction IO), [services.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/ss/services.c) (`security_sidtab_hash_stats`, `security_context_to_sid_core`, `security_bounded_transition`), [sidtab.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/ss/sidtab.c) (`sidtab_context_to_sid`, `sidtab_hash_stats`), [hooks.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/hooks.c) (`selinux_setprocattr`), [fs/proc/base.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/fs/proc/base.c) (`proc_pid_attr_write`), [mls.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/ss/mls.c) (`mls_context_isvalid`); AOSP Android 10 and 15 `private/app_zygote.te`, Android 15 [te_macros](https://android.googlesource.com/platform/system/sepolicy/+/android-15.0.0_r1/public/te_macros), `private/users` and `private/mls_decl`; bionic Android 15 [errno-base.h](https://android.googlesource.com/platform/bionic/+/android-15.0.0_r1/libc/kernel/uapi/asm-generic/errno-base.h) for the Linux errno wire codes and [getentropy.cpp](https://android.googlesource.com/platform/bionic/+/android-15.0.0_r1/libc/bionic/getentropy.cpp) for candidate entropy (getrandom with a /dev/urandom fallback).
- Applicability: the supported Android API floor is 29. Collection requires the application's UID (>=10000), exactly `u:r:app_zygote:s0`, canonical acceptance of all candidates and access to the nodes. The statistics interface was also inspected in ACK android14-5.15 at `76efa001ea197723c0423fdb9136e83b483f7aa1` and android14-6.1 at `3b0884642a507e556489aec2ff359379fe44c9d2`; the same S_IRUGO node and `entries: %d` first line are present in deprecated/android-4.14-stable at `014241ad77dda0eafbdf671d5b8e86917d8ec97e`, deprecated/android-4.19-stable at `a8bf86a0e0fa05070897a210d706d5c4d83c26ac`, android11-5.4 at `91d385eb2a413918a037a93089f8e29910fdf707`, android12-5.4 at `250657e3e4fa0189d0ebf710093551ba4a1ea9c1` and android12-5.10 at `ba7e98f3605e140fe13a76e5068409cfdc68da4f`. This source comparison does not certify every OEM/backport or older kernel. Eight separated categories within c0..c1023 produce bounded stock candidates; rejection or changed canonicalization makes the experiment unsupported/inconclusive. There are no CPU instruction or vendor-specific assumptions.
- Visibility limits: statistics count global entries through an RCU traversal; neither per-context membership nor an atomic transaction/measurement is exposed. Other processes can add entries, a policy reload can change the table, and hooks can hide both reload metadata and statistics. Quiet controls cannot eliminate these possibilities. ENOENT is unavailable, not proof that the interface is unsupported. A refused open is different from an issued but rejected attr/current write, and a malformed attr/current control rejected with EACCES (setcurrent denied) leaves the experiment permission limited. A carrier label that selinuxfs rejects contradicts the running process and is inconclusive, not unsupported. A fault, timeout, seccomp trap or incomplete child report is inconclusive/unavailable and never a finding. The preload's retained capture is not freshly sampled on every rescan.
- Result states: not collected, complete, unsupported, permission limited, unavailable, inconclusive, with typed stage and raw errno/counter/context records. `complete` says that both rounds ran, not that counters establish a particular integrity conclusion.
- Interpretation: the SELinux consumer interprets the measurements. No tool identity, root verdict or security guarantee is returned by this capability.

The direct transactions run after the existing isolated status-page check and before the
libselinux context/access checks. They do not use libselinux's AVC cache or map the status
page themselves. All candidate generation and allocation happens before fork; the child
uses fixed buffers and POSIX IO. The existing child runner bounds execution to 1000 ms
and subsequent reaping to 250 ms. Up to eight candidate contexts can remain registered
in each live/backup SID table until policy replacement. The positive control can additionally
register the carrier context if that table did not already contain it (at most nine contexts
per table); the child also produces bounded AVC denials. The malformed controls register nothing,
and with setcurrent granted the attr/current control fails at conversion without an AVC denial.
Exiting the child isolates process identity changes, not these kernel effects. If a later preload
step throws, the Kotlin fallback payload still carries the finished capture.

Validation: JVM payload, mapping and interpretation regressions and injected host-native
control-flow/parser tests cover failure handling, including the attr/current control, EPERM
rejections and a rejected carrier label. No real device was attached for the
initial implementation. Stock/pre-fix/fixed-kernel paired device validation remains required;
source review and injected host tests do not establish sensitivity or false-positive rates.


### App Zygote AVC lookup counters (experimental)

- Observable signal: a pinned disposable child records AVC lookup deltas and diagnostic A/B timings, while the preload parent independently records 512 A/B pairs after an isolated control preflight and before the full AVC workload. Both paths retain timing medians, block directions, CPU observations and explicit completion or failure state. The parent sample remains available if later child collection fails.
- Producing subsystem: the SELinux LSM's attr/current handler (`selinux_setprocattr`; `selinux_lsm_setattr` in 6.12) reached through procfs `proc_pid_attr_write`, the AVC's per-CPU cache statistics, and selinuxfs's `avc/cache_stats` node.
- Mechanism: `avc_lookup` increments the running CPU's `lookups` counter (`this_cpu_inc`) on every AVC query, and each `avc_has_perm` makes one. The stock handler checks SETCURRENT with one `avc_has_perm` and then converts any value that does not start with a newline: A names no type and fails conversion with EINVAL, while B skips conversion and fails with EINVAL on the empty SID, so each rejected write costs one lookup. `selinux_file_permission` adds no query for a descriptor the same task opened under an unchanged policy. `sel_avc_get_stat_idx` prints one row per possible CPU in ascending order, so the child maps its CPU to a row through `/sys/devices/system/cpu/possible` and requires the row count to equal the possible-CPU count; every row must also satisfy hits + misses = lookups, which is how `sel_avc_stats_seq_show` derives hits. The child must be on its CPU with a single-CPU affinity before and after each batch, because a cpuset move (`cpuset_attach_task`) or a paused CPU (`select_fallback_rq`) replaces the affinity. Both controls must fail with EINVAL before anything is measured, and any later write outcome other than EINVAL stops the experiment.
- References: ACK android15-6.6 at `783025351c5fb3bcb4591d8fc61cbbd709aa4bcf`: [avc.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/avc.c) (`avc_cache_stats_incr`, `avc_lookup`, `avc_has_perm_noaudit`, `avc_has_perm`), [selinuxfs.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/selinuxfs.c) (`sel_avc_get_stat_idx`, `sel_avc_stats_seq_show`, `sel_make_avc_files`), [hooks.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/hooks.c) (`selinux_setprocattr`, `selinux_file_permission`), [Kconfig](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/Kconfig) (`SECURITY_SELINUX_AVC_STATS`, default y and not overridden by `arch/arm64/configs/gki_defconfig`), [drivers/base/cpu.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/drivers/base/cpu.c) (the `possible` cpulist), [kernel/cgroup/cpuset.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/kernel/cgroup/cpuset.c) (`cpuset_attach_task`) and [kernel/sched/core.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/kernel/sched/core.c) (`select_fallback_rq`); the same statistics code and SETCURRENT-before-conversion order in deprecated/android-4.14-stable `014241ad77dda0eafbdf671d5b8e86917d8ec97e`, android12-5.10 `ba7e98f3605e140fe13a76e5068409cfdc68da4f` and android16-6.12 `e65d894191a4f781c98ca3fe40d147d058483419`. AOSP system/sepolicy at android-10.0.0_r1, android-15.0.0_r1 and android-16.0.0_r1: [`private/app_zygote.te`](https://android.googlesource.com/platform/system/sepolicy/+/refs/tags/android-15.0.0_r1/private/app_zygote.te) (`allow app_zygote self:process setcurrent`, `selinux_check_context(app_zygote)` and `selinux_check_access(app_zygote)`, which [`public/te_macros`](https://android.googlesource.com/platform/system/sepolicy/+/refs/tags/android-15.0.0_r1/public/te_macros) expands to `r_dir_file(app_zygote, selinuxfs)`), `private/genfs_contexts` (`genfscon selinuxfs /`), `domain.te` (`r_dir_file(domain, sysfs_devices_system_cpu)`; no `auditallow` covers setcurrent) and Android 15 `private/app_neverallows.te` (`neverallow all_untrusted_apps selinuxfs:file no_rw_file_perms`). Modified handlers: KernelSU `kernel/feature/selinux_hide.c` `my_setprocattr` at [3f388ef](https://github.com/tiann/KernelSU/blob/3f388ef137c78e1ca0c92c0ada3b8717cdcc4302/kernel/feature/selinux_hide.c), [v3.2.5](https://github.com/tiann/KernelSU/blob/b0bc817b4e966aa6aa830834eaf6ef765d821d40/kernel/feature/selinux_hide.c), [v3.3.0](https://github.com/tiann/KernelSU/blob/932014ab5b2c9b74a3d11e2ec4d17dd10fc9442e/kernel/feature/selinux_hide.c) and [ab23091](https://github.com/tiann/KernelSU/blob/ab23091edfeddc774e1e880b0919b211808a193e/kernel/feature/selinux_hide.c) (SETCURRENT checked before the backup-policy parse), [df03912](https://github.com/tiann/KernelSU/blob/df03912f70d92ff2aa9762ef82d607033d37e1da/kernel/feature/selinux_hide.c) (checked only after a failed parse), `ksu_selinux_hide_enable` and `ksu_selinux_hide_unhook` (the hook is installed only while hiding is enabled), and the head of the unmerged [PR #3875](https://github.com/tiann/KernelSU/pull/3875) at `5d8678b23ddffa367fd7e55bc7687b92565e9777` (an unaudited precheck through `avc_has_perm_noaudit`, with an audited fallback).
- Applicability: API 29+ app_zygote carriers with an application UID (>=10000), `u:r:app_zygote:s0` with an optional MLS category suffix, enforcing SELinux, both controls rejected with EINVAL, a CPU the child may be pinned to, and a cache_stats node, which exists only with `CONFIG_SECURITY_SELINUX_AVC_STATS`. AOSP policy grants app_zygote read access to the node and ordinary apps none. The handler order and statistics format match in the ACK branches listed; device and OEM kernels are not certified. No CPU instruction, ABI layout or vendor behaviour is assumed; 32-bit bionic's 32-CPU `cpu_set_t` bounds CPU selection, and more than 256 possible CPUs leaves the counters uncollected.
- Visibility limits: the counter counts every AVC query on the CPU, so other tasks and the counter reads add lookups; a batch falls in a 1x or 2x band only while that extra activity stays under a tenth of the batch. A hook can add or skip queries the counter cannot attribute, and a kernel without the node, or a policy that denies it, leaves only timing. Stock kernels already handle A and B differently, so timing records direction rather than a universal kernel invariant. One lookup per payload does not exclude a dual-policy parser. The invalid writes register no context and do not change the child SID.
- Result states: not collected, collected, timing only, permission limited, unsupported, unavailable, inconclusive, with the step and errno that ended collection, the payload and return value of an unexpected write, identity change, child end, exit status and signal, the pinned CPU, its row, the row and possible-CPU counts, per-batch deltas and timing medians. `collected` only says that four rounds were counted.
- Carrier startup limitation: when the dedicated App Zygote service fails to start or its binding dies before returning a snapshot, the AVC and timing readings are explicitly unavailable with the carrier failure reason. No A/B pairs were measured in that case, so the missing result must not be treated as a negative detection. Only complete physical-device preload samples are suitable for validating collection reliability; environment-specific test kernels do not establish detection accuracy.
- Validation: JVM and injected host-native tests cover preflight gating, carrier serialization, CPU changes and partial reports. Limited device testing exposed App Zygote startup failures and CPU-dependent timing directions; it does not establish collection reliability or detection accuracy.
- Interpretation: the SELinux consumer classifies the per-batch AVC deltas independently of timing direction. The capability returns raw timing statistics and lookup counters, not a tool identity or root verdict. Timing is a separate informational UI row; it never raises integrity status or counts as an independent root indicator. See feature/selinux/EVIDENCE.md for the #3877 source comparison and limitations.

The AVC and controlled-write carrier gates accept the kernel-reported category suffix rather
than require a category-free context or a fixed category pair. AOSP's
[`seapp_contexts` on Android 10](https://android.googlesource.com/platform/system/sepolicy/+/refs/tags/android-10.0.0_r1/private/seapp_contexts)
uses `levelFrom=all` for app_zygote, while
[Android 15](https://android.googlesource.com/platform/system/sepolicy/+/refs/tags/android-15.0.0_r1/private/seapp_contexts)
and [Android 16](https://android.googlesource.com/platform/system/sepolicy/+/refs/tags/android-16.0.0_r1/private/seapp_contexts)
use `levelFrom=user`. Android 15 libselinux's
[`android_seapp.c`](https://android.googlesource.com/platform/external/selinux/+/refs/tags/android-15.0.0_r1/libselinux/src/android/android_seapp.c)
`set_range_from_level` derives two user categories (c512,c768 for user 0), adding two app
categories for `LEVELFROM_ALL`. The entry check matches the complete `u:r:app_zygote:s0`
prefix with an end boundary or `:c` followed by a digit; it does not reimplement kernel MLS
validation or infer category values from a UID. AVC compares the entire final label with the
captured initial label; controlled writes do so after each refused candidate and control pair.
Adding, removing or changing categories during collection invalidates the run even when the
process still reports app_zygote. UID checks and all syscall/counter controls remain required.

Source-derived lookups per rejected write, for an app_zygote caller allowed SETCURRENT:

| Handler | A | B |
| --- | --- | --- |
| Stock ACK 4.14, 5.10, 6.6 and 6.12; KernelSU with SELinux hiding disabled | 1 | 1 |
| KernelSU 3f388ef through ab23091 with hiding enabled, including v3.2.5 and v3.3.0 | 1 | 2 |
| KernelSU df03912 with hiding enabled | 1 | 1 |
| Unmerged KernelSU PR #3875 head with hiding enabled, `avc_has_perm_noaudit` resolved | 2 | 2 |
| The same head when that symbol is not resolved | 1 | 2 |

The table describes the cited source paths at those revisions, not forks, backports or later changes,
and no device measurement has confirmed it. KernelSU main has contained df03912 since 2026-10-09;
v3.3.0, published 2026-08-28, is the latest release and predates it.

The child runs after the controlled context-write probe and before the policyload oracle, with a
2000 ms run and 250 ms reap deadline. A complete child run issues 33,858 writes (two controls, 1,088 timed
and 32,768 counted) and reads cache_stats 17 times. It sends a fixed-size record at each step and
after each round, so a timeout or signal still shows where collection stopped; the parent treats a
missing, partial, overfull or non-final record as inconclusive. Buffers are fixed and only
async-signal-safe calls follow fork.

Validation: injected host-native tests cover category-free, user-derived and app/user-derived carrier labels, field-boundary rejection and complete-label identity changes; they also cover the parsers, the possible-CPU row mapping, counter
wrap-around, every control-flow outcome, child outcomes and JNI framing; JVM tests cover payload
validation, containment of a malformed nested payload, the retained preload path and the consumer's
classification bands. Readable counters were reported on an Android 14 GKI 5.15 device and a GKI
6.12 virtual device during development, without recorded measurements; no stock or hiding-enabled
device measurement establishes sensitivity or false-positive rates.

### Controlled process-context writes

- Observable signal: one disposable app_zygote child issues two rounds of thirteen candidate context writes to `/proc/thread-self/attr/current`. Each round has malformed and stock-label controls both before and after the candidates. Every open errno, write errno and byte count survives separately, together with child termination, completed rounds and identity checks.
- Producing subsystem: procfs's `proc_pid_attr_write`, the SELinux LSM `selinux_setprocattr`, and the loaded policy's context-to-SID conversion.
- Mechanism: ACK checks `setcurrent` before conversion. A malformed payload rejected by an issued write with EINVAL establishes that this caller reaches conversion; the known stock app_zygote label must then be rejected by an issued write with EACCES. AOSP lets app_zygote dyntransition only to isolated_app, and `neverallow app_zygote { domain -isolated_app }:process dyntransition`, which compatibility testing enforces on device policy, rules out the self-transition, so the stock label fails at the dyntransition check after conversion. Conversion ends in `policydb_context_isvalid`, which for `object_r` skips the role, user and MLS-range authorization checks: file candidates `u:object_r:<type>:s0` test only whether the type exists, while process candidates `u:r:<type>:s0` also need role `r` to be authorized for the type. A candidate is recognized only when both issued writes return EACCES and all four control pairs pass. EPERM is not equivalent: procfs can reject the opener/writer relationship before the LSM hook. `proc_pid_attr_write` also returns EACCES before the hook when the target task is not the writer; the thread-self path and malformed control avoid interpreting that refusal as conversion. Open denials, interrupted writes and successful or short writes cannot establish recognition. The latter stop the experiment immediately. UID and current label are checked after each refused candidate and after controls.
- References: [Android SELinux](https://source.android.com/docs/security/features/selinux), [ZygotePreload API](https://developer.android.com/reference/android/app/ZygotePreload); ACK android15-6.6 [hooks.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/hooks.c) (`selinux_setprocattr`), [base.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/fs/proc/base.c) (`proc_pid_attr_write`), [services.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/ss/services.c) (`string_to_context_struct`), [policydb.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/ss/policydb.c) (`policydb_context_isvalid`) and [mls.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/ss/mls.c) (`mls_context_isvalid`); AOSP Android 10, 15 and 16 [`private/app_zygote.te`](https://android.googlesource.com/platform/system/sepolicy/+/refs/tags/android-15.0.0_r1/private/app_zygote.te) (self setcurrent, dyntransition only to isolated_app, and the neverallow above), with [Customizing SELinux](https://source.android.com/docs/security/features/selinux/customize) for compatibility-tested neverallow rules. The same permission/conversion ordering was inspected in ACK android12-5.10 `ba7e98f3605e140fe13a76e5068409cfdc68da4f`, android13-5.15 `d2101e7384ec08fe13cc9faf5eccaa6a84048ac9`, android14-6.1 `9ea8d8374e5e5d746011645b845200e53a13dafe`, and android16-6.12 `e65d894191a4f781c98ca3fe40d147d058483419`. KernelSU [selinux.h at df03912](https://github.com/tiann/KernelSU/blob/df03912f70d92ff2aa9762ef82d607033d37e1da/kernel/selinux/selinux.h) defines `ksu` and `ksu_file`; its [rules.c](https://github.com/tiann/KernelSU/blob/df03912f70d92ff2aa9762ef82d607033d37e1da/kernel/selinux/rules.c) creates the policy types. Its [sepolicy.c](https://github.com/tiann/KernelSU/blob/df03912f70d92ff2aa9762ef82d607033d37e1da/kernel/selinux/sepolicy.c) `add_type` authorizes every role for a new type, so the earlier `u:r:ksu_file:s0` form happened to convert there; other policy patchers need not, which is why file candidates (`ksu_file`, `magisk_file`, `lsposed_file`, `xposed_data`, `xposed_file`, `zygisk_file`, `yukizygisk_file`) use `object_r` ([ReZygisk bfa54ef5](https://github.com/PerformanC/ReZygisk/blob/bfa54ef5bb55a3dfd43c6309db950ef1327a6553/module/src/sepolicy.rule), [NeoZygisk cc0bbba7](https://github.com/JingMatrix/NeoZygisk/blob/cc0bbba7c2e0215b0f3fe1fb27e2ee88ade9e688/module/src/sepolicy.rule), [YukiZygisk e97cdde7](https://github.com/Rouyashiki/YukiZygisk/blob/e97cdde746359e0c3ebb407c36538d7d5392e3a3/kernel/feature/policy/sepolicy.rule)).
- Applicability: API >=29, application UID >=10000 and `u:r:app_zygote:s0` with an optional MLS category suffix. User, role, type and sensitivity must match at their field boundaries; empty/non-category suffixes and labels such as `app_zygote_extra` or `s00` are unsupported. The category suffix is retained in the captured initial label and every later identity comparison. Unexpected labels, OEM permissions or failed controls leave collection unsupported, limited or inconclusive. The SID-table experiment retains its separately documented category-free carrier restriction. No CPU instruction, ABI layout or vendor-specific behavior is assumed. The JNI entry belongs exclusively to selinuxpolicy; consumers receive the existing four-column result records with a controls record and schema validation.
- Visibility limits: context-to-SID hooks can reject a live-valid label against a backup policy, so repeated EINVAL cannot exclude hidden policy extensions. A recognized type can be supplied by another modification or an OEM; names do not establish an installed tool. The additional legacy catalog labels are candidates, not a certified family classifier. Controls bound the interpretation to the checked ACK sequence; an arbitrary modified handler can imitate it. This observation shares SELinux mechanisms with the context-query and SID-table probes.
- Result states: controlled context recognition, tested context not recognized, unsupported, permission limited, unavailable, inconclusive. Legacy error-only SUCCESS, DETECTED_NON_EINVAL and SecurityException records remain readable but cannot establish a finding.
- Interpretation: recognized contexts provide warning-level supporting policy evidence only. All-negative and failed collection states provide no clean-integrity verdict. Successful/short writes, identity changes, incomplete records, signals, seccomp traps and timeouts invalidate all candidate classifications.

The child uses fixed buffers and async-signal-safe IO, with the existing 1000 ms run and
250 ms reap deadlines. A write uses one fresh FD and one syscall; it is never retried or
appended after EINTR/short output. Parent/carrier identity cannot be changed by child writes.
Exiting does not undo context registration or AVC denials: at most thirteen candidate labels
plus the stock control can be registered in each consulted SID table. The preload snapshot
is retained rather than resampled at each UI refresh.

Validation covers production native flow and JNI serialization with injected IO/child outcomes,
transaction error preservation, Kotlin framing and preload round trips, legacy-result rejection,
consumer interpretation and warning presentation. Injection is not validation of fork safety or
of an Android kernel. Real stock, unsynchronized-hiding, synchronized-hiding and df03912 device
measurements remain required; no sensitivity or false-positive rate has been measured.

### Zygote file access

- Observable signal: paired access responses for `u:r:zygote:s0` targeting `u:object_r:unshare_lock_file:s0` (file lock) and `u:object_r:zygisk_file:s0` (socket file write).
- Producing subsystem: the existing app-zygote preload queries libselinux, android.os.SELinux and the SELinuxFS access node against the live policy.
- Mechanism: the optional rule plan retains stable API pairs. Raw replay resolves class and permission numbers through SELinuxFS. The carrier transports the query, result, permission decision, generation and controls to the same scan epoch.
- References: [Android 15 app_zygote policy](https://android.googlesource.com/platform/system/sepolicy/+/android-15.0.0_r1/private/app_zygote.te), [libselinux access checks](https://android.googlesource.com/platform/external/selinux/+/android-15.0.0_r1/libselinux/src/checkAccess.c), [ACK sel_write_access](https://android.googlesource.com/kernel/common/+/dd9c02ccfe27/security/selinux/selinuxfs.c#866) and [security_compute_av_user](https://android.googlesource.com/kernel/common/+/dd9c02ccfe27/security/selinux/ss/services.c#1155).
- Applicability: requires a verified app-zygote preload with access to the query interfaces. Tested on Android 15 ARM64 with kernel 6.6.30.
- Visibility limits: EINVAL on the write can indicate an unknown context. Receipt of an allow does not show which component installed the policy or whether the permission was exercised.
- Result states: stable allows and denials, invalid context, conflicting repeated answers, inaccessible or incomplete raw collection. Optional API edges do not participate in legacy control stability.
- Interpretation: these rules stay outside the SELinux alert list. The [Zygisk detector](../../feature/zygisk/EVIDENCE.md#provider-configuration) evaluates the configuration evidence.
