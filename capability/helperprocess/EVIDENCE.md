# Helper process capability evidence record

Status: reviewed

The helper process capability runs probes in a separate helper process and in an isolated process, and returns their snapshots to the LSPosed, Mount, Native Root and Virtualization detectors. The evidence is the difference between process views.

## Signals

### Process supplementary groups

- Observable signal: the helper's parent PID and supplementary GIDs in its own /proc/self/status.
- Producing subsystem: kernel task credentials exposed by procfs and zygote's process setup.
- Mechanism: a separate Binder operation reads Groups and the current parent without calling the native snapshot, EGL or mount probes. The isolated service requires Process.isIsolated on bind and explicitly disables app zygote. Empty groups remain distinct from a missing or malformed Groups field.
- References: [ACK android15-6.6 fs/proc/array.c, lines 199–206](https://android.googlesource.com/kernel/common/+/refs/heads/android15-6.6/fs/proc/array.c#199) prints every supplementary group; [AOSP Android 16 SetGids, lines 534–555](https://android.googlesource.com/platform/frameworks/base/+/android16-release/core/jni/com_android_internal_os_Zygote.cpp#534) describes group inheritance during specialization.
- Applicability: the existing helper service lifecycle and supported isolated-service API surface. LSPosed verifies that the helper and app have the same parent before interpreting readproc.
- Visibility limits: read, parse, binding and profile failures leave groups unknown. The caller must verify the intended process profile and parent. Vendor specialization may differ from AOSP. No inference is made from unavailable data.
- Result states: collected with groups, collected with an empty set, unavailable.
- Interpretation: this capability only returns process data. LSPosed owns the missing-readproc warning; the capability does not classify tracing or frameworks.

### Cross-process identity and mount view

- Observable signal: the helper's and isolated process's mount namespace, mount anchors, dex path and UID identity, and the per-process mount view scan.
- Producing subsystem: zygote's specialization of each process and the kernel's namespaces.
- Mechanism: zygote gives an isolated process its own UID and a fresh mount namespace; an app virtualization host or a root profile that changes the main process does not change the isolated one the same way. The mount view scan compares tables without the size= and nr_inodes= options of tmpfs, devtmpfs and rootfs: the kernel prints them only while they differ from half of the current RAM, so a change in total RAM after boot would split otherwise identical tables, such as the app data tmpfs zygote mounts without a size.
- References: frameworks/base core/jni/com_android_internal_os_Zygote.cpp (per-process UID and mount setup, MountAppDataTmpFs); kernel/common Documentation/filesystems/proc.rst (ns and mountinfo); kernel/common mm/shmem.c (shmem_show_options compares capacity with the current totalram_pages()).
- Applicability: every release that supports isolated services.
- Visibility limits: a helper that fails to bind or start leaves its snapshot unavailable. A binding the system stops before the helper connects, as it does to every service of the package when another of its processes fails to start, is bound once more, because nothing ran in the helper yet.
- Result states: collected, unavailable.
- Interpretation: consumers decide which drift is significant.

### Sacrificial syscall pack, honeypots and EGL

- Observable signal: the results of syscall, timing and trap honeypots run in a disposable process, and the EGL vendor and renderer.
- Producing subsystem: the kernel, the CPU and the GPU driver stack.
- Mechanism: hypervisors and translators change trap and timing behaviour, and emulators expose software renderers.
- References: bionic libc/SECCOMP_BLOCKLIST_APP.TXT and libc/SYSCALLS.TXT (which syscalls an app process may make); system/core debuggerd/include/debuggerd/handler.h (the SIGSYS handler every process inherits writes a tombstone). Discovery only for the honeypot thresholds and renderer strings.
- Applicability: assembly traps are ABI specific.
- Visibility limits: seccomp refuses syscalls the app filter lacks, such as openat2 and pidfd_open on Android 11, so the syscall pack runs in a disposable child whose SIGSYS handler exits instead of leaving a tombstone, and a refusal marks the pack blocked for the rest of the helper process.
- Result states: collected, blocked, unavailable.
- Interpretation: consumers treat these as corroboration.

### Native isolated mount snapshot

- Observable signal: mount records, process UID, mount namespace inode and mount anchors from the native isolated service.
- Producing subsystem: Android 17 zygote_next and kernel procfs.
- Mechanism: the manifest native service loads the existing libmain.so and returns a typed decoded snapshot to Mount and Sui; no root identity is used.
- References: frameworks/base/core/java/android/content/pm/ServiceInfo.java; kernel/common fs/proc_namespace.c (show_mountinfo); feature/mount/EVIDENCE.md.
- Applicability: API 37 and later; other releases are unsupported.
- Visibility limits: binding, UID, namespace and payload failures remain unavailable. A missing marker does not prove a device is unmodified.
- Result states: ready, unsupported, unavailable.
- Interpretation: feature consumers own artifact attribution and severity.
