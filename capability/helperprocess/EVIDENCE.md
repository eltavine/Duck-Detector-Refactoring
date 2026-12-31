# Helper process capability evidence record

Status: reviewed

The helper process capability runs probes in a separate helper process and in an isolated process, and returns their snapshots to the LSPosed, Zygisk, Mount, Native Root and Virtualization detectors. The evidence is the difference between process views.

## Signals

### Regular helper namespace provenance

- Observable signal: the regular helper's PID namespace link alongside its existing mount link, UID, package name and profile.
- Producing subsystem: Android process specialization and Linux procfs namespace links.
- Mechanism: the helper reads its own namespace. A payload with a missing or non-regular profile or duplicated identity or namespace fields is ineligible for pairing. Keep existing isolated payloads independent.
- References: frameworks/base core/jni/com_android_internal_os_Zygote.cpp (android-10.0.0_r1 through android-16.0.0_r2), kernel/common fs/proc/namespaces.c and fs/nsfs.c (android11-5.4, android15-6.6 and android16-6.12).
- Applicability: regular helper only, with PID namespace support dependent on kernel configuration.
- Visibility limits: absence, permission errors and malformed data cannot establish a shared namespace.
- Result states: observed link, errno, denial or missing input.
- Interpretation: the capability transports observations. The Virtualization feature owns comparison and grading.

### Factory-time procfs metadata

- Observable signal: two stat results with inode numbers and ctime, or a failure with the lookup stage and errno where available.
- Producing subsystem: AppComponentFactory creation, Android libcore stat and Android Common Kernel per-process procfs lookup.
- Mechanism: after the existing early read-counter attempt, collect once for the six named Zygisk read helpers. Query the reference before the target. A missing reference stops the comparison. Validate regular files, device identity, distinct positive inodes and checked nanosecond arithmetic. Only the first request consumes the snapshot. A skipped callback cannot be recovered at service startup.
- References: [Android 16 LoadedApk](https://android.googlesource.com/platform/frameworks/base/+/android-16.0.0_r1/core/java/android/app/LoadedApk.java#272), [ActiveServices isolated service naming](https://android.googlesource.com/platform/frameworks/base/+/android-16.0.0_r1/services/core/java/com/android/server/am/ActiveServices.java#907), [StructStat](https://developer.android.com/reference/android/system/StructStat#st_ctim), [Android 10 libcore](https://android.googlesource.com/platform/libcore/+/android-10.0.0_r1/luni/src/main/native/libcore_io_Linux.cpp#482), [Android 16 libcore](https://android.googlesource.com/platform/libcore/+/android-16.0.0_r1/luni/src/main/native/libcore_io_Linux.cpp#487).
- Applicability: API 29+ with the host factory callback enabled. The isolated process name can include a service class suffix. The metadata step only uses Os.stat on the current process, after the existing I/O descriptor has closed.
- Visibility limits: optional kernel configuration, access restrictions, earlier framework lookups, cached entries and callback availability limit what is observed. A second request cannot reuse a snapshot.
- Result states: pair, missing reference, permission limited, unavailable or absent snapshot.
- Interpretation: [Zygisk](../../feature/zygisk/EVIDENCE.md#startup-procfs-metadata-timing) owns validation across helpers and reporting. No clock threshold or inference about file reads is applied here.

### Paired startup counters

- Observable signal: three pairs of ordinary and isolated process readings, each with syscr, syscw, optional rchar and wchar, and the byte length of the actual UTF-8 process name.
- Producing subsystem: Android 15 ActiveServices creates distinct isolated service instances. The Android Common Kernel reports process-wide task accounting.
- Mechanism: bind the same ordinary service and a new isolated instance concurrently in each pair. Use one ASCII instance length from each of 5–10, 18–24 and 35–46 in shuffled order. Android appends the instance to the component name and uses that name to form the isolated process name. Validate the process role, exact instance, Binder sender UID, component, parent, PID, name length and start time. Require the host UID for ordinary replies and a distinct isolated UID for isolated replies. Sample at the start of Service.onCreate, before the client request. Unbind and wait for Binder death before the next pair. One scan epoch shares the result, including collection failures. Cancellation propagates without publishing an unfinished batch.
- References: [Android service contract](https://developer.android.com/guide/topics/manifest/service-element), [Context.bindIsolatedService](https://developer.android.com/reference/android/content/Context#bindIsolatedService(android.content.Intent,%20int,%20java.lang.String,%20java.util.concurrent.Executor,%20android.content.ServiceConnection)), [Android 15 Messenger sender](https://android.googlesource.com/platform/frameworks/base/+/android-15.0.0_r1/core/java/android/os/Handler.java#937), [Process.isIsolatedUid](https://android.googlesource.com/platform/frameworks/base/+/android-15.0.0_r1/core/java/android/os/Process.java#981), [Android 15 ContextImpl](https://android.googlesource.com/platform/frameworks/base/+/android-15.0.0_r1/core/java/android/app/ContextImpl.java#2045), [instance construction](https://android.googlesource.com/platform/frameworks/base/+/android-15.0.0_r1/services/core/java/com/android/server/am/ActiveServices.java#4760), [process naming](https://android.googlesource.com/platform/frameworks/base/+/android-15.0.0_r1/services/core/java/com/android/server/am/ActiveServices.java#881), [ActivityThread](https://android.googlesource.com/platform/frameworks/base/+/android-15.0.0_r1/core/java/android/app/ActivityThread.java#7206), [ACK procfs](https://android.googlesource.com/kernel/common/+/dd9c02ccfe27/fs/proc/base.c#2976), [VFS accounting](https://android.googlesource.com/kernel/common/+/dd9c02ccfe27/fs/read_write.c#589) and [prctl](https://android.googlesource.com/kernel/common/+/dd9c02ccfe27/kernel/sys.c).
- Applicability: Android 15, ARM64 process, kernel release 6.6 and default Application. Both services are private and use the system zygote. Collection has a 15-second budget after acquiring the process slot.
- Visibility limits: on this kernel task_dump_owner can assign the read-only proc entry to root. Only a validated disposable helper with dumpability zero temporarily enables it around opening its own /proc/self/io. This briefly changes helper visibility. Restore before reading and terminate on restoration failure. The app process keeps its flags. Bind failure, cold-start validation failure, unreadable counters, truncation or timeout can prevent a complete comparison.
- Result states: complete batch, unsupported or unavailable with partial pairs and reason. Missing or malformed byte fields stay unknown without losing valid syscall counts. The report receives name lengths only.
- Interpretation: the service captures all earlier thread-group work. It cannot distinguish individual calls or their destinations. [Zygisk](../../feature/zygisk/EVIDENCE.md#provider-startup-io) and [LSPosed](../../feature/lsposed/EVIDENCE.md#cold-start-io-comparison) interpret the same observations separately.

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

The EGL collector preserves the calling thread's display, context and distinct draw/read surfaces
around its temporary context, then releases only its own objects. See the
[Khronos binding contract](https://github.com/KhronosGroup/EGL-Registry/blob/main/sdk/docs/man/eglMakeCurrent.xml)
and [Android 15 eglMakeCurrentImpl](https://android.googlesource.com/platform/frameworks/native/+/android-15.0.0_r1/opengl/libs/EGL/egl_platform_entries.cpp#977).
Restoration failure is logged and the probe attempts to release its own binding; the already-read
renderer evidence is retained. Startup/runtime call sites, sampling frequency and classification
remain unchanged. This fixes caller-state loss; it does not establish the cause of Samsung #550.

### Native isolated mount snapshot

- Observable signal: mount records, process UID, mount namespace inode and mount anchors from the native isolated service.
- Producing subsystem: Android 17 zygote_next and kernel procfs.
- Mechanism: the manifest native service loads the existing libmain.so and returns a typed decoded snapshot to Mount and Sui; no root identity is used.
- References: frameworks/base/core/java/android/content/pm/ServiceInfo.java; kernel/common fs/proc_namespace.c (show_mountinfo); feature/mount/EVIDENCE.md.
- Applicability: API 37 and later; other releases are unsupported.
- Visibility limits: binding, UID, namespace and payload failures remain unavailable. A missing marker does not prove a device is unmodified.
- Result states: ready, unsupported, unavailable.
- Interpretation: feature consumers own artifact attribution and severity.
