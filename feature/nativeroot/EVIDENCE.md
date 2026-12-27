# Native Root evidence record

Status: reviewed

The Native Root detector asks whether kernel-level root solutions (KernelSU and its forks, APatch or KernelPatch, Magisk) leave evidence an ordinary app can observe. Findings are evidence of root tooling; their absence does not prove a device is unrooted.

## Signals

### Process credentials and visible privileged package names

- Observable signal: process leader real, effective, saved and filesystem UIDs, the caller's Android UID and native thread credentials. Separately, a visible UID 0 process name may coincide with a visible system package in a priv-app directory.
- Producing subsystem: Zygote specialization, Linux credentials, procfs and PackageManager.
- Mechanism: compare the first three Uid values with Process.myUid and getresuid. Preserve any UID 0 or disagreement when the other source is absent. The package check uses positive-statm UID 0 samples, the package-like part of argv[0], an exact current-user package name, nonzero UID, FLAG_SYSTEM and a recognized original APK location. Query at most 24 distinct candidates in a bounded worker.
- References: frameworks/base core/jni/com_android_internal_os_Zygote.cpp (setresuid), core/java/android/content/pm/ApplicationInfo.java and bionic libc/{include/unistd.h,SYSCALLS.TXT} on android-10.0.0_r1 and android-16.0.0_r2. See [PackagePartitions](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/android16-release/core/java/android/content/pm/PackagePartitions.java), services/core/java/com/android/server/pm/{InitAppsHelper,ComputerEngine}.java on android15-release and android16-release, [visibility](https://developer.android.com/training/package-visibility), kernel/common fs/proc/{array,base}.c and kernel/sys.c (android14-6.1, android15-6.6 and android16-6.12).
- Applicability: Android 10 onward. UID comparison is namespace-relative. The filesystem UID is contextual. The OEM partition is excluded because the reviewed partition table does not designate it a priv-app root.
- Visibility limits: threads may change credentials independently. Process exit, PID reuse, name aliases, hidepid, SELinux, updated system packages, name reuse and inventory filtering can affect these observations.
- Result states: consistent within scope, warning for an observed mismatch or overlap, support when data or controls are incomplete. No visible candidates means no package comparison.
- Interpretation: overlap does not establish APK ownership or impersonation. Neither method independently sets a root-family flag.

### Diagnostic socket creation

- Observable signal: creation and close status for one NETLINK_INET_DIAG socket in a confirmed ordinary untrusted_app domain.
- Producing subsystem: Android application SELinux policy and the kernel netlink socket class.
- Mechanism: check creation only, close any returned descriptor immediately. No diagnostic request, connection enumeration, or traffic capture occurs.
- References: [OsConstants](https://developer.android.com/reference/android/system/OsConstants), system/sepolicy private/app_neverallows.te and private/seapp_contexts (android-10.0.0_r1, android-13.0.0_r1 and android-16.0.0_r2). In kernel/common android11-5.4, android14-6.1, android15-6.6 and android16-6.12, security/selinux/hooks.c maps NETLINK_SOCK_DIAG to netlink_tcpdiag_socket. See also net/netlink/af_netlink.c and net/core/sock_diag.c.
- Applicability: API 29–37, only the reviewed ordinary app domain names. SDK hosts in other domains retain a support result.
- Visibility limits: creation denial cannot establish which security layer refused access. A successful open does not establish whether a request would return any records.
- Result states: denial, allowed, allowed with close failure, unsupported, restricted or unavailable.
- Interpretation: permission to create the socket warrants review against the AOSP baseline. No claim of leaked connection data is made.

### Isolated page residency comparison

- Observable signal: agreement or divergence in the existing KernelPatch page observation under the host and a separate isolated service.
- Producing subsystem: Android service isolation, Binder sender identity, process security policy and anonymous memory residency.
- Mechanism: reuse the host snapshot and run only the same bounded set of page trials in the service. A new reply endpoint checks the sender UID and result shape. Each side requires four complete trials, valid controls and the existing kernel scope. Compare presence of a hit, preserving both counts.
- References: see KernelPatch supercall probes below. Also [service isolation](https://developer.android.com/guide/topics/manifest/service-element), frameworks/base services/core/java/com/android/server/am/ActiveServices.java, core/java/android/os/{Handler,Process}.java, core/java/android/app/ContextImpl.java, frameworks/native libs/binder/IPCThreadState.cpp and system/sepolicy private/isolated_app.te on android-10.0.0_r1 and android-16.0.0_r2. See kernel/common android11-5.4, android15-6.6 and android16-6.12 drivers/android/binder.c, fs/open.c and mm/mincore.c.
- Applicability: ordinary ARM64 app, supported host sample through kernel 6.6, non-exported isolated service without app zygote. API 35+ uses Process.isIsolatedUid. Earlier releases require the normal isolated app-ID range.
- Visibility limits: sequential samples can differ for legitimate policy reasons. A 3.5-second reply deadline bounds the wait, not a synchronous platform call. Unbinding cancels the request lifecycle but cannot interrupt native work already in progress.
- Result states: agreement, warning on divergence, unavailable for missing controls, unsupported ABI or kernel, invalid reply, service death, binding failure, timeout or seccomp denial.
- Interpretation: this experimental comparison reuses the host sample and adds no independent attribution to APKey_Hide or another provider. Agreement does not override a standalone positive.
- Validation: on an ARM64 API 36 emulator with Android 15 kernel 6.6.66 both scans observed ordinary and isolated counts of 0/4. The diagnostic socket returned EACCES and the UID sources agreed. Modified-device positive controls remain unverified.

### KernelPatch supercall probes

- Observable signal: whether syscall 45 reads its first argument before the truncate body rejects a negative length (superkey residency), and the full/empty latency ratio for a long and an empty key (experimental timing evidence).
- Producing subsystem: the arm64 kernel syscall table, which KernelPatch patches.
- Mechanism: a stock kernel rejects the negative length in do_sys_truncate before deriving a user pointer, so an untouched page stays non-resident; KernelPatch's handler reads arg0 first and faults it in.
- References: [ACK android15-6.6 fs/open.c](https://android.googlesource.com/kernel/common/+/refs/heads/android15-6.6/fs/open.c) (do_sys_truncate rejects a negative length before any path lookup); [fs/namei.c](https://android.googlesource.com/kernel/common/+/refs/heads/android15-6.6/fs/namei.c) (an empty path fails in getname_flags, while the full path proceeds to lookup); [KernelPatch 84169d5d](https://github.com/bmax121/KernelPatch/commit/84169d5d6be12e589ccac81d71dcebb80b22043a) (handler change and three reference averages).
- Applicability: arm64 processes only; the negative superkey result is trusted only on kernels up to 6.6, where KernelPatch's read faults the page.
- Visibility limits: seccomp can block syscall 45 in the child; other ABIs use another syscall numbering and report the probes as not run.
- Result states: residency detected, residency clean within its supported scope, unavailable; timing unavailable (other ABI, blocked, unmeasured, non-positive or non-finite samples/ratio), timing ratio below threshold, elevated timing ratio.
- Interpretation: the separate residency probe retains its version and control requirements. NativeTest FindAPatch uses a different workload and an inclusive 2.0 threshold, reported as a reference on the existing ratio without changing its verdict. Timing ratios above the provisional 3.0 threshold produce only a WARNING, with no root-family flag; lower ratios remain SUPPORT and cannot exclude the older leak or KernelPatch. Ratios cancel common multiplicative scaling, but not additive syscall overhead or differing path-lookup costs. The three upstream averages and the reported additional device (7.1569/3.6943 us, ratio 1.94) are reference samples, not population bounds; cross-device positive/negative calibration remains unperformed.

### Netlink permission boundary

- Observable signal: whether RTM_GETLINK or RTM_GETNEIGH dumps are answered, and whether they expose a physical MAC or a LAN neighbour.
- Producing subsystem: SELinux's netlink_route_socket checks in the kernel and the loaded policy.
- Mechanism: ACK requires nlmsg_readpriv and nlmsg_getneigh when the policy carries Android's netlink config bits; untrusted app domains are denied them.
- References: kernel/common security/selinux/nlmsgtab.c (android11-5.4 through android15-6.6); external/selinux libsepol/src/write.c at android-11.0.0_r1 through android-14.0.0_r1; system/sepolicy app_neverallows.te and untrusted_app_25/27/29/30.te at android-11, 12 and 13 and main; platform/cts tests/tests/selinux/common SELinuxTargetSdkTestBase.java.
- Applicability: RTM_GETLINK is denied from Android 11 to apps targeting SDK 30 or later and from Android 13 to every untrusted app; RTM_GETNEIGH is denied only from Android 13 to apps targeting SDK 32 or later.
- Visibility limits: the check is skipped where the denial does not apply to this process, which the target SDK of an SDK host decides.
- Result states: enforced, not enforced, not applicable, not evaluated.
- Interpretation: an answered request that exposes hardware addresses is a DANGER finding about the boundary, without attributing it to a particular root solution. A full RTM_GETLINK send accepted in a verified, applicable untrusted app domain is independently WARNING if no physical MAC is confirmed; reuse the same request and suppress the weaker finding when the MAC leak is confirmed. ACK `32477eb3fa` net/netlink/af_netlink.c calls security_netlink_send before delivery; security/selinux/hooks.c checks the message-specific permission synchronously. Successful send does not prove the receiving handler returned a valid dump. The Android 17 ordinary-app fixture received EACCES for both RTM_GETLINK and RTM_GETNEIGH; the auxiliary positive path has method-row fixtures, not a modified-device control.

### KernelSU prctl timing

- Observable signal: one CPU produces three consecutive rounds matching both distance and cosine timing classifiers. This is warning-level supporting evidence, never a root or KernelSU family flag.
- Producing subsystem: the AArch64 virtual counter around raw prctl calls, affected by kernel/security hooks, scheduling, virtualization, and counter configuration.
- Mechanism: independent preflight and sequential sampling per eligible candidate CPU, with two adjacent invalid options controlling a candidate option. Every vector requires consistent EINVAL rejections without retries; each classifier pair requires retained majority support. Present/online/effective-affinity snapshots surround each window and are compared with the sampling pthread mask. Exact histograms and joint features are classified in domain. See [the complete profile and validation limits](KERNELSU_TIMING.md).
- References: [KernelSU v0.9.5 commands](https://github.com/tiann/KernelSU/blob/v0.9.5/kernel/ksu.h), [handler](https://github.com/tiann/KernelSU/blob/v0.9.5/kernel/core_hook.c), [KernelSU v0.6.9 manager gate](https://github.com/tiann/KernelSU/blob/v0.6.9/kernel/core_hook.c), [KernelSU-Next v1.0.2 handler](https://github.com/KernelSU-Next/KernelSU-Next/blob/v1.0.2/kernel/core_hook.c), [Bionic syscall definitions](https://android.googlesource.com/platform/bionic/+/refs/heads/main/libc/SYSCALLS.TXT), [PowerManager.isInteractive](https://developer.android.com/reference/android/os/PowerManager#isInteractive()). Reviewed sources establish interface assumptions, not measured detection accuracy or compatibility with every fork.
- Applicability: a 64-bit AArch64 ordinary app UID with equal real/effective UID, readable counter, bindable CPU, interactive system, accepted preflight and verified affinity cleanup. A non-exported same-UID process contains counter faults and other fatal failures.
- Visibility limits: unsupported architectures/UIDs, missing context/library, rejected preflight, failed affinity, incomplete CPU coverage, noninteractive transitions, deadlines, cancellation and worker death cannot mean absence. A complete non-match still cannot exclude root.
- Confounders: counter frequency, hypervisors, syscall/security hooks unrelated to KernelSU, CPU hotplug/cpusets, thermal/load/interrupt noise and instrumentation. Baseline counter distributions and false-positive/false-negative rates have not been measured on devices.
- Result states: not evaluated, inconclusive, pattern not observed in complete coverage, repeated supporting pattern. Collection preserves unavailable/unsupported/partial/noninteractive/cancelled/deadline/worker-death/protocol errors separately, including actual CPU, per-CPU preflight, frequency, bounded syscall outcomes/retries, per-window eligibility snapshots, retained support/validity, per-round metrics and cleanup status. Complete non-match requires stable coverage of all present CPUs; offline, disallowed, budget-excluded or changed CPUs remain explicitly partial.
- Interpretation: a repeated pattern is supporting warning evidence only; neither a non-match nor an incomplete run proves that KernelSU or root is absent.
- Validation: JVM mathematical boundary, per-core orchestration, strict JNI parsing, binary payload, sparse CPU inventory, hotplug/cpuset, histogram-support, syscall-outcome/retry and presentation tests; the production native translation unit is host-tested with fake counters/syscalls and affinity failures. These are software checks, not real-device calibration.

### KernelSU interfaces

- Observable signal: the KernelSU prctl magic, the read-only supercall through a sacrificial child, [ksu_driver] and [ksu_fdwrapper] descriptors, the su SELinux domain, and devpts labels.
- Producing subsystem: KernelSU's kernel module or built-in patches.
- Mechanism: KernelSU answers its own prctl option and installs its driver through the reboot magic, and labels su PTYs as ksu_file.
- References: Discovery only: these interfaces follow KernelSU's behaviour as implemented by the probes; KernelSU's source was not reviewed in this pass.
- Applicability: KernelSU and forks that keep these interfaces.
- Visibility limits: KernelSU hides most interfaces from apps it does not grant; seccomp can block the helper's reboot call.
- Result states: detected, clean, blocked, unavailable.
- Interpretation: direct interface answers are DANGER; a blocked or unattempted probe reduces coverage.

### Residual init.rc hook timing (experimental)

- Observable signal: the interaction between thread comm `init` and a private regular file named `init.rc` in raw arm64 fstat batch durations. The control file is an independent, same-size, same-permissions regular file named `data.rc`; Android forbids hard links to untrusted apps, so the pair matches metadata rather than the inode.
- Producing subsystem: KernelSU's early-boot read/fstat hooks and ACK task names, dentries and d_path.
- Mechanism: [KernelSU b609757, is_init_rc and ksu_install_rc_hook](https://github.com/tiann/KernelSU/blob/b609757fad4441b88e73966c5dc12e4788be9d3b/kernel/runtime/ksud_integration.c#L405-L471) test comm, regular-file type and dentry name before d_path. Failed boot-time recognition can leave the hooks installed. [5486a0e / PR 3924](https://github.com/tiann/KernelSU/commit/5486a0e27d5b417dd6769ebca955016d513c7584) removes the short-name test to handle bind mounts. Private files fail the final full-path comparison and never enter RC injection.
- References: [ACK android14-6.1 kernel/sys.c](https://android.googlesource.com/kernel/common/+/bb5a6085be4a3639bc50ef4ec04309dc723a0663/kernel/sys.c) (PR_SET_NAME/PR_GET_NAME), [fs/stat.c](https://android.googlesource.com/kernel/common/+/bb5a6085be4a3639bc50ef4ec04309dc723a0663/fs/stat.c) (vfs_fstat), [fs/d_path.c](https://android.googlesource.com/kernel/common/+/bb5a6085be4a3639bc50ef4ec04309dc723a0663/fs/d_path.c), [fs/namespace.c](https://android.googlesource.com/kernel/common/+/bb5a6085be4a3639bc50ef4ec04309dc723a0663/fs/namespace.c) (bind mounts retain source dentries); [Bionic Android 16 SYSCALLS.TXT](https://android.googlesource.com/platform/bionic/+/android-16.0.0_r2/libc/SYSCALLS.TXT) (lp64 fstat), [NDK native APIs](https://developer.android.com/ndk/guides/stable_apis).
- Applicability: arm64 native processes and kernels retaining this specific hook implementation. Normal successful early boot removes these hooks; late-load skips installation. This is not a version-wide KernelSU detector. Other ABIs explicitly report unsupported.
- Visibility limits: app-private temporary files only; a scoped async worker owns the temporary comm and CPU affinity and must complete before input/FD cleanup, including on exceptions. Every syscall's inode, device, mode, size, ownership and link count for its own file, each batch's singleton affinity mask/current CPU/name, balanced condition order, a cooperative time budget and explicit cleanup are checked. Wire parsing and typed analysis reject retained batch totals that cannot fit the one-second budget. Partial or failed runs remain unavailable/inconclusive.
- Result states: not run, unsupported, collection/cleanup failure, incomplete/noisy samples, no repeatable interaction, repeatable positive interaction. Raw batches and per-order contrasts are exported with the row.
- Interpretation: every result is SUPPORT, never a root/KernelSU flag or an all-clear result. The repeatability rule describes this experiment, not detection accuracy, causal attribution or a calibrated false-positive bound. OEM tracing/LSM behavior, frequency changes, scheduler effects and correlated noise can confound timing. No physical-device positive/negative calibration has been performed. See [experiment and validation matrix](INIT_RC_TIMING.md).

### SUSFS setresuid side channel

- Observable signal: how the kernel answers a child's setresuid to a lower uid.
- Producing subsystem: the kernel's credential checks and any SUSFS or KernelSU hook on them.
- Mechanism: bionic's app seccomp filter allows setresuid, so the call reaches the kernel, which returns EPERM to an unprivileged app; old SUSFS hooks kill the child instead.
- References: bionic libc/SECCOMP_BLOCKLIST_APP.TXT and libc/seccomp/seccomp_policy.cpp.
- Applicability: every ABI; regular app processes, not app zygote children.
- Visibility limits: fork or waitpid can fail, which leaves the result not observed.
- Result states: denied, killed, UID changed, not observed.
- Interpretation: SIGKILL and a successful UID change are DANGER; only a denial is Normal.

### Root solution paths and temp root artifacts

- Observable signal: root manager paths, residue paths and temp root tooling in /data/local/tmp.
- Producing subsystem: the filesystem as seen through DAC and SELinux.
- Mechanism: root solutions keep their files in fixed locations, and public temp-root tools stage their payloads in /data/local/tmp.
- References: system/core rootdir/init.rc (AOSP never creates /data/adb); system/sepolicy private/file_contexts (/data/adb is adb_data_file) and private/untrusted_app_all.te (apps may stat shell_data_file); NVD CVE-2026-43499 for the GhostLock tooling names.
- Applicability: every release; /data/adb exists only where a root solution or userdebug adbd created it.
- Visibility limits: a path whose parent this app cannot search is not observable; such rules are reported, not counted as checked.
- Result states: present, absent, not observable.
- Interpretation: present paths are findings at their catalog severity; unobservable paths reduce coverage to SUPPORT.

### Process, cgroup, mount namespace and kernel traces

- Observable signal: suspicious processes, per-UID cgroup trees that disagree with the Java view, mount namespace drift between the app and an isolated helper, and root tokens in kallsyms, modules, uname or properties.
- Producing subsystem: procfs and cgroupfs, the mount namespace set up by zygote, and the kernel's exported symbol tables.
- Mechanism: root solutions run daemons, give processes distinct mount namespaces, and leave kernel symbols or properties with recognisable names.
- References: kernel/common Documentation/filesystems/proc.rst (status, mountinfo, ns); frameworks/base core/jni/com_android_internal_os_Zygote.cpp for zygote's per-app mount setup. Discovery only for the token catalogs.
- Applicability: every release; kallsyms addresses and modules are usually hidden from apps.
- Visibility limits: /proc of other UIDs is normally denied; denied entries are counted, not read as clean.
- Result states: detected, clean, limited, unavailable.
- Interpretation: kernel and process tokens are indirect evidence and never outweigh a direct probe.

### Package directory activity diagnostic

- Observable signal: directory-level IN_OPEN/IN_ACCESS counts from this package's inherited app_zygote inotify watch during a setMimeGroup stimulus window. Named child events, baseline activity and malformed events remain separate diagnostics.
- Producing subsystem: Android PackageManager settings persistence and ACK VFS/fsnotify/inotify. The event stream does not identify the accessor.
- Mechanism: the stimulus requests a packages.list rewrite; an empty event name identifies the watched directory itself. Counts and timing cannot establish that KernelSU's search_manager ran. Changing a count threshold or delaying collection cannot supply the missing process identity.
- References: [PackageManager.setMimeGroup](https://developer.android.com/reference/android/content/pm/PackageManager#setMimeGroup(java.lang.String,%20java.util.Set%3Cjava.lang.String%3E)); AOSP Android 16 r2 [PackageManagerService](https://android.googlesource.com/platform/frameworks/base/+/android-16.0.0_r2/services/core/java/com/android/server/pm/PackageManagerService.java) (setMimeGroup and coalesced settings writes); ACK android15-6.6 revision `3a8b5df06c041e54b2d9d6751f542858758eb29d`, [inotify_event ABI](https://android.googlesource.com/kernel/common/+/3a8b5df06c041e54b2d9d6751f542858758eb29d/include/uapi/linux/inotify.h) (no accessor PID/UID), [OPEN_FMODE](https://android.googlesource.com/kernel/common/+/3a8b5df06c041e54b2d9d6751f542858758eb29d/include/linux/fs.h) (preserves __FMODE_NONOTIFY), [iterate_dir](https://android.googlesource.com/kernel/common/+/3a8b5df06c041e54b2d9d6751f542858758eb29d/fs/readdir.c) (calls fsnotify_access), and [fsnotify_file/fsnotify_perm](https://android.googlesource.com/kernel/common/+/3a8b5df06c041e54b2d9d6751f542858758eb29d/include/linux/fsnotify.h) (file notifications and permission notifications share suppression). SukiSU Ultra revision `45fab659b621d53138f9bb9c0c1829219aa07c1c`, [util.h](https://github.com/SukiSU-Ultra/SukiSU-Ultra/blob/45fab659b621d53138f9bb9c0c1829219aa07c1c/kernel/include/util.h) and [throne_tracker.c](https://github.com/SukiSU-Ultra/SukiSU-Ultra/blob/45fab659b621d53138f9bb9c0c1829219aa07c1c/kernel/manager/throne_tracker.c), use non-notifying directory opens and conditionally skip manager searches. These source revisions do not establish the binary running on a reported device.
- Applicability: the watch requires Android 12 or later and a package directory readable from app_zygote. AOSP [AppZygoteInit](https://android.googlesource.com/platform/frameworks/base/+/android-16.0.0_r2/core/java/com/android/internal/os/AppZygoteInit.java) and [Zygote JNI](https://android.googlesource.com/platform/frameworks/base/+/android-16.0.0_r2/core/jni/com_android_internal_os_Zygote.cpp) exempt descriptors opened during preload from the fork check; Android 11 is not admitted. The ACK revision establishes reviewed 6.6 semantics, not all vendor kernels. No ABI-specific instruction is used.
- Visibility limits: ordinary system access is a possible source of events, not an attribution established by these counts. FMODE_NONOTIFY suppresses notifications from the associated file operations, not every independent filesystem event. fanotify permission events cannot recover notifications suppressed before delivery. Kernel logs and privileged tracing are not ordinary-app prerequisites. Watch denial, unapplied stimulus, carrier lifecycle failures and all existing diagnostic counters remain visible.
- Result states: events observed without attribution; no directory events observed; watch denied; unavailable or failed collection/stimulus. Both observed and zero-event method/scan rows are INFO/SUPPORT. An unavailable diagnostic does not reduce the coverage of independent root probes.
- Interpretation: no root finding, runtime signal, root-family flag, warning or danger is derived from these counts. Zero events do not exclude a scan or KernelSU. The legacy ksuThroneHunt identifier and raw fields remain available; its deprecated detected property always returns false. Regression coverage includes the reported open=3/access=3/raw=42 pattern, zero events, partial failures, method summaries, card facts and exported reports. Device-level process attribution remains unverified.

### KernelSU manager manifest and shell tmp metadata

- Observable signal: the public manager manifest under the KernelSU package name, and the owner, mode and inode of /data/local/tmp.
- Producing subsystem: PackageManager's package inventory and the filesystem.
- Mechanism: public manifest traits are an auxiliary manager fingerprint; a changed shell tmp owner or mode indicates changed metadata.
- References: frameworks/base core/java/android/content/pm/PackageManager.java; system/core rootdir/init.rc (/data/local/tmp is created shell:shell). Discovery only for the manager manifest traits.
- Applicability: package visibility and filesystem access depend on the Android release and process context.
- Visibility limits: restricted package visibility reduces coverage; a high inode alone is weak.
- Result states: present, not observed, limited, unavailable.
- Interpretation: manifest traits are auxiliary; shell tmp owner or mode drift is a warning. These probes retain their independent evidence semantics.

### Experimental fsnotify SRCU close timing

- Observable signal: repeatedly elevated whole-instance inotify close latency in candidate-overlap windows of a synchronous dynamic-permission update, relative to both idle and post-update sequential controls.
- Producing subsystem: ACK fsnotify mark destruction, the global `fsnotify_mark_srcu` reader domain, and Android's legacy permission/settings persistence path.
- Mechanism: closing an inotify instance with a mark destroys its group, flushes the mark reaper and waits for a global SRCU grace period. A long-lived reader elsewhere can delay the app's close. Legacy synchronous `addPermission` changes write PackageManager settings, including packages.list; the reader used by old KernelSU's package observer could scan synchronously within that domain. User-space Binder windows establish candidate overlap only.
- References: [PackageManager public API](https://developer.android.com/reference/android/content/pm/PackageManager#addPermission(android.content.pm.PermissionInfo)); AOSP permission, settings and backend sources and five pinned ACK branch revisions in [the design and validation record](SRCU_TIMING.md). KernelSU [ab23091e](https://github.com/tiann/KernelSU/commit/ab23091edfeddc774e1e880b0919b211808a193e) defers normal scans to task_work outside SRCU; [6b5f55bd](https://github.com/tiann/KernelSU/commit/6b5f55bd95e9c412bafd1dbe1431032cd32baa20) removes the manager-absent full scan. These commits narrow the hypothesis rather than establish a positive signature.
- Applicability: explicit consent only, default disabled; Android 12–14 (API 31–34) legacy backend, because Android 11 stores the tree's record and its readback cannot confirm a change; reviewed kernel families 5.10, 5.15, 6.1, 6.6 and 6.12; all four supported ABIs, using CLOCK_MONOTONIC rather than architecture registers. Kernel release is a conservative admission gate, not verification of vendor behavior.
- Visibility limits: no direct observation of packages.list, the kernel reader, its identity, or its lifetime. OEM backend changes, sandbox denials, unrelated readers, PackageManager load, CPU scheduling and concurrent SDK scans can defeat interpretation. Latest KernelSU normally eliminates the hypothesized reader; inline failure fallbacks and forks remain possible. The known pre-fix lock inversion can stall system_server or the kernel; a private-process watchdog bounds host waiting but cannot recover either. Cleanup after process death is unconfirmed.
- Result states: not requested; unsupported Android/kernel; unavailable permission tree/name; native, trigger, cleanup or IPC failure; busy; timed out; collected but inconclusive; delay not observed; repeatable delay. All samples retain timestamps, stage and errno; failed native windows remain diagnostic evidence. Too few overlap samples, a quota hit or an invalid control is inconclusive.
- Interpretation: 12 complete randomized three-arm rounds, at least eight overlap samples per arm, a scale-relative p95 gap in 10 rounds with replication across each four-round block, and stable controls produce an experimental WARNING about contention. A stimulated close that outlasts both controls' longest close by six scales is inconclusive rather than absent, because one reader blocks one close and a p95 misses it once a window holds 20 samples. This is not direct root evidence, does not set any root-family identity, and cannot produce DANGER. Thresholds await device calibration. Negative or unavailable timing cannot exclude KernelSU and never supplies All Clear on its own. An unsupported Android or kernel leaves Native Root coverage unchanged; an applicable run that fails or stays inconclusive reduces it.

### Wrapped PTY reopen reference growth

- Observable signal: three wrapped-PTY reopen batches leave roughly one allocated file object per successful reopen, while interleaved idle/direct-terminal windows stay bounded and a delayed sample retains the growth.
- Producing subsystem: KernelSU's file-wrapper operations, VFS file ownership, proc FD path resolution and ACK's system-wide file allocation counter.
- Mechanism: the pre-fix successful `ksu_wrapper_open` path retains the reference returned by `dentry_open` after the wrapper takes its own reference. Closing the wrapper drops only one reference. Direct terminal opens avoid this wrapper path. `file-nr` measures approximate allocated file objects, not this process's descriptors or an exact reference count.
- References: [KernelSU pre-fix file_wrapper.c](https://github.com/tiann/KernelSU/blob/51c217863c5e1fb639501e92ef17ac6d0cf90c92/kernel/infra/file_wrapper.c), [reference balancing fix](https://github.com/tiann/KernelSU/commit/ae4b787d4bafc2884dd6a13a5a272a10ce13db24), ACK kernel/common [file_table.c](https://android.googlesource.com/kernel/common/+/3a8b5df06c041e54b2d9d6751f542858758eb29d/fs/file_table.c) and [tty_io.c](https://android.googlesource.com/kernel/common/+/3a8b5df06c041e54b2d9d6751f542858758eb29d/drivers/tty/tty_io.c); source applicability, protocol, thresholds and validation limits are recorded in [the technical reference](research/wrapper-reference-leak/README.md).
- Applicability: an existing character-mode anonymous-inode PTY wrapper in this process, an accessible direct devpts terminal with matching `TIOCGDEV`, and readable modern `file-nr` accounting. All four supported ABIs use platform APIs rather than instruction probes. No version alone proves the fix is present; ordinary unprivileged app processes usually lack a candidate. No root request is made.
- Visibility limits: procfs, ioctl and terminal permissions, namespaces and vendor accounting can prevent evaluation. Matching TTY numbers cannot prove underlying mount identity across distinct devpts mounts. Wrappers outside this process and non-PTY wrappers are not evaluated. Every control open must retain the pinned direct descriptor's device/inode/rdev identity.
- Result states: not requested, no candidate/not evaluated, unavailable, permission limited, malformed counter, I/O failure, timed out, cleanup failure, noisy/inconclusive, complete without the pattern, repeated growth.
- Interpretation: repeated growth is WARNING only and sets no root/family flag; correlated global activity remains a confounder. Noise stops further stimulus. Complete quiet samples cannot exclude fixed KSU or other root infrastructure. Failure/inconclusive states reduce coverage; no candidate is outside this method's applicability. Each scanner permits one attempt, including exceptions/cancellation, and at most 768 wrapped reopens; a new scanner has a new budget. The eight-second deadline is cooperative, and affected kernels can retain induced references after process exit. Thresholds lack cross-device calibration and no attached-device differential validation has been performed.

### App-owned PTY Binder file descriptor transfer

- Observable signal: the PackageManager service returns the same own-package path through a fresh caller-owned, app-labelled PTY as through an ordinary file descriptor, or rejects the transfer while ordinary controls succeed.
- Producing subsystem: Binder FD transfer and SELinux receiver permissions, independently of local PTY ownership/label checks.
- Mechanism: read-only own-package query with an ordinary FD control; transfer the caller's PTY only if its owner and app devpts label are verified; on rejection repeat the ordinary control. No remote state mutation.
- References: kernel/common (ACK `32477eb3fa`), drivers/android/binder.c and security/selinux/hooks.c (selinux_binder_transfer_file); frameworks/base `5dc587ee35be`, Binder.java and PackageManagerShellCommand.java; NativeTest-publish checker.cpp (FindPtyPermissionLoophole).
- Applicability: Android 13–17 ordinary apps with native library, valid PTY label and accessible service.
- Visibility limits: failed controls, hidden service access, unexpected output, Binder deadlines, ROM policy differences; a rejection is not a specific SELinux errno proof.
- Result states: matching PTY output, controlled rejection, unavailable.
- Interpretation: matching output independently warrants WARNING, even when the local devpts check is negative; confirmed local anomaly retains its existing stronger verdict. Both are included in the existing devpts method row. Android 17 ordinary-app fixture observed controlled rejection.

### Legacy statx/newfstatat timing and procfs child atime

- Observable signal: median ratio of fstatat/statx elapsed groups, and the difference in earlier-than-reference procfs inode atime counts for two child groups.
- Producing subsystem: VFS syscall paths, procfs inode lifetime and atime policy.
- Mechanism: alternate 20 groups of 10 calls to the same missing path with ENOENT controls; compare the central two sorted values per syscall. For atime, run five triggered groups followed by five control groups of five own children, with child-only PR_SET_DUMPABLE=1, pause, original coarse clock reference and bounded per-child cleanup. The repository schedules the separate JNI phase exclusively against participating scans before the asynchronous MIME stimulus. Parent-death protection is retained; liveness is checked after stat rather than in the measurement window.
- References: kernel/common (ACK `32477eb3fa`), fs/stat.c, fs/proc/base.c and fs/inode.c; NativeTest-publish checker.cpp (FindDelayedSyscall, FindSulist) supplies the experimental thresholds.
- Applicability: statx Android 11+ where both syscall numbers and controls are available; child atime requires working fork/stat/cleanup. The Android 17 ordinary-app fixture exercised both.
- Visibility limits: scheduling and clock overhead, seccomp, inode instantiation and atime policy, process visibility, fork/cleanup failures; the probe does not establish system-wide idleness or identify who instantiated the procfs inode.
- Result states: ratio >=1.1 or count difference >=10 (equivalent to original >=2.0 sum of group fractions), below threshold, unavailable or unsupported.
- Interpretation: the atime threshold hit independently produces DANGER without requiring another root indicator; statx timing hits produce DANGER on ARM64 and WARNING for the non-ARM64 fallback; below threshold cannot exclude a root framework. Failed applicable runs reduce coverage. Neither observation identifies KernelSU or SUList alone; modified-environment calibration is outstanding.

## Known gaps

- The KernelSU interface probes and the kernel token catalogs rest on tool behaviour, not on a reviewed tool source.
- The devpts check treats a root-owned PTY as root evidence, which userdebug builds also produce.
