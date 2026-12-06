# LSPosed evidence record

Status: reviewed

The LSPosed detector asks whether an Xposed-style framework (LSPosed, EdXposed, LSPatch and similar) is active in this process or installed on the device. Runtime signals in this process are direct evidence; package and policy signals are corroboration.

## Signals

### Runtime classes, loaders and bridge state

- Observable signal: Xposed, libXposed and LSPosed classes reachable from app and boot class loaders, suspicious ClassLoader chains, and live XposedBridge fields.
- Producing subsystem: ART class loading in this process.
- Mechanism: the framework injects its bridge classes into the app's class loader hierarchy and keeps hook state in static fields.
- References: Discovery only: the class names, loader names and fields follow the LSPosed and Xposed APIs; their sources were not reviewed in this pass.
- Applicability: every release the frameworks support.
- Visibility limits: reflection on hidden fields can be blocked; frameworks can rename classes.
- Result states: detected, clean.
- Interpretation: live bridge state and injected classes are direct evidence and danger.

### Stacks, callbacks, binder bridge and logcat

- Observable signal: XposedBridge or LSPHooker frames in current and synthetic stacks, an uncaught exception handler that points to the framework, LSPosed bridge transactions on activity and serial services, framework log tags visible to the app, and framework Unix sockets, descriptors and environment variables in this process.
- Producing subsystem: ART stacks, the framework's binder bridge, and logd.
- Mechanism: hooked methods run through the framework's callbacks, and the framework serves its bridge over existing system service binders.
- References: Discovery only: the frame tokens, transaction codes and log tags follow LSPosed's observed behaviour.
- Applicability: every release; logcat shows other apps' logs only where logd allows.
- Visibility limits: binder probes depend on hidden API access; logcat usually shows only this app's entries.
- Result states: detected, clean, unavailable.
- Interpretation: framework frames and bridge answers are danger; log tags are supporting evidence.

### Package service output and Binder timing

- Observable signal: a fixed package shell-command argument error containing a legacy hook fingerprint, and latency ratios for the activity service's four NativeTest transaction paths.
- Producing subsystem: PackageManager shell command dispatch and Binder transaction handling.
- Mechanism: the expected missing-argument exception supplies a response control for the server-side stack observation. Timing reproduces NativeTest InitTransactions: 20 complete rounds, each with 100 synchronous calls for the control and each of four targets, using action 2 and the original parcel fields. JNI resolves ServiceManager, Parcel and IBinder methods once, prepares fresh parcels for every batch, retains references for the collection, and invokes IBinder.transact using the original batch clock and payload. Service lookup and Kotlin cancellation/frame callbacks are outside the timed loop; a native CLOCK_MONOTONIC check before each transaction and after the batch prevents starting another call after deadline expiry. This check adds small measured overhead. An in-flight synchronous call cannot be interrupted. Actual Choreographer frame callbacks separate rounds, adapting the original EGL render-loop separation to the dashboard without blocking its UI thread; this is not the identical NativeActivity rendering workload. Only the Binder timing phase runs exclusively against participating scans; preceding and following probes use ordinary shared admission. The SDK Detector.run entry point participates in the same gate. The gate does not stop independent background activity or an already in-flight Binder call after its deadline. Per-round raw elapsed nanoseconds are retained in the report. The direct bridge probes remain independent.
- References: frameworks/base `5dc587ee35be`, core/java/android/os/Binder.java, services/core/java/com/android/server/pm/PackageManagerShellCommand.java; frameworks/libs/modules-utils `a11fa5c`, BasicShellCommandHandler; inspected LSPosed-Irena `0c2a7798` and Sui `2d81fb2` bridge handlers. NativeTest-publish checker.cpp (FindSystemServer, FindTransactions) supplies the legacy markers and thresholds, not an AOSP guarantee.
- Applicability: server observation on Android 13–17; timing requires an accessible activity Binder. Both handled and unhandled replies are timed; the response is not required to be unhandled.
- Visibility limits: hidden APIs, service visibility, synchronous Binder deadlines and scheduling noise. The original action-2 workload is used. GET_BINDER handling may change remote state; SR and Pumpcin contracts are not verified independently. Each scan starts a fresh sample; an incomplete round or a failed/expired scan is not carried across scans.
- Result states: server expected response without marker, marker present, unavailable or unsupported; timing above threshold (>1.4 for LSPosed, SR and Pumpcin, >1.7 for Sui), below threshold, partial coverage, unavailable.
- Interpretation: either a validated server marker or an original timing predicate independently produces DANGER, without requiring a direct bridge hit. Timing remains heuristic evidence and does not establish framework identity. A direct bridge answer retains its stronger verdict; partial or failed timing is not a complete negative.

### Zygote permission GIDs

- Observable signal: a granted app permission is missing its mapped supplementary GID, or the plain isolated helper is missing readproc (GID 3009).
- Producing subsystem: zygote's permission GID assignment for the app and group inheritance for a plain isolated child.
- Mechanism: the existing Zygote permissions method combines the app's /proc/self/status audit with a lightweight group query to the shared isolated helper. The helper must have the ISOLATED profile and the same parent as the app. The app itself is not required to have readproc. The two observations remain separate in the details and neither failure erases a finding from the other.
- References: frameworks/base data/etc/platform.xml (permission to GID mapping); [AID_READPROC, line 173](https://android.googlesource.com/platform/system/core/+/android16-release/libcutils/include/private/android_filesystem_config.h#173); [init.zygote64.rc, line 5](https://android.googlesource.com/platform/system/core/+/android16-release/rootdir/init.zygote64.rc#5); [ProcessList.java, lines 1879–1882](https://android.googlesource.com/platform/frameworks/base/+/android16-release/services/core/java/com/android/server/am/ProcessList.java#1879); [SetGids, lines 534–555](https://android.googlesource.com/platform/frameworks/base/+/android16-release/core/jni/com_android_internal_os_Zygote.cpp#534); [ACK proc Groups, lines 199–206](https://android.googlesource.com/kernel/common/+/refs/heads/android15-6.6/fs/proc/array.c#199). The [reviewed Android 10, 11, 16 and 17 paths](../zygisk/SYSTEM_PTRACE_IO.md#isolated-readproc-check) all retain readproc for a plain isolated child.
- Applicability: mapped granted permissions for the host audit; the ordinary isolated helper with app zygote disabled for the readproc audit. Even if no host permission maps to an audited GID, the isolated check still runs.
- Visibility limits: absent or malformed Groups, helper failures, wrong profiles and different parents reduce coverage without implying missing groups. An empty successful group list is observable absence. Vendor changes may differ from the AOSP inheritance path. The shared helper is a separate process from Zygisk's I/O service, which still checks its own readproc precondition.
- Result states: host permission mismatch (existing DANGER), isolated readproc missing (WARNING/yellow), consistent, partial or unavailable. Positive results take priority over reduced coverage in the existing method row and report.
- Interpretation: missing isolated readproc adds one yellow warning and does not establish ptrace or identify an injection framework. The existing host permission mismatch severity is unchanged; the previous documentation calling it a warning did not match the implementation. Zygisk no longer displays or counts a second readproc warning. No new card or method is added.

### Dirty policy rules and native traces

- Observable signal: LSPosed-related allowed edges from the SELinux oracle, framework mappings in /proc/self/maps and keyword residue in readable heap regions (fault-safe pipe copy without requiring access to /proc/self/mem or generating self-read IN_ACCESS events).
- Producing subsystem: the loaded SELinux policy and this process's memory.
- Mechanism: LSPosed ships policy rules and maps its native libraries into hooked processes.
- References: capability/selinuxpolicy/EVIDENCE.md for the oracle; kernel/common Documentation/filesystems/proc.rst for maps. Discovery only for the LSPosed rule names and library names.
- Applicability: the maps and heap probes need libduckdetector.
- Visibility limits: an untrusted oracle is reported at lower confidence; unreadable maps reduce coverage.
- Result states: rule present, untrusted, detected, unavailable.
- Interpretation: a trusted LSPosed rule is danger, an untrusted one at most warning; maps hits are danger.

### ART ClassLinker registered ClassLoader list

- Observable signal: the count of live `ClassLoader` entries in ART's `ClassLinker::class_loaders_` circular doubly linked list (`std::list<ClassLoaderData>`), correlated against the JVM-reachable `ClassLoader` graph across app and thread chains.
- Producing subsystem: ART runtime (`JavaVMExt`, `Runtime`, `ClassLinker`, and `IndirectReferenceTable`) in `libart.so`.
- Mechanism: every live `ClassLoader` weak global reference is registered in `ClassLinker::class_loaders_` so ART's GC and class table traversal keep track of loaded dex spaces. Even when injected framework, module, or sandbox `ClassLoader` instances are detached from the application's parent `ClassLoader` chain, removing them from `ClassLinker::class_loaders_` would break class resolution or GC root visiting. Reading through `PipeMemoryReader` avoids `/proc/self/mem` `IN_ACCESS` events and GUP COW faults. On `arm64-v8a`, top-byte tagged Scudo/MTE heap pointers are untagged (`& 0x00ffffffffffffff`) only for bounds and `/proc/self/maps` segment checks while preserving the original tagged addresses for pipe reads and node link comparisons. Each candidate `Runtime` slot is verified against per-segment `libart.so` read-only data (vtable) and executable (first virtual method) mappings; candidate libc++ `std::list` sentinels must strictly agree across forward walk, backward walk, and `sentinel + 2*ptr` `__size_`, and every node payload must match `ClassLoaderData` (`jweak` `IndirectRefKind::kWeakGlobal = 3`, `ClassTable*`, `LinearAlloc*`). If zero or multiple ambiguous candidates match, the probe fails closed (`available = false`).
- References: art/runtime/jni/java_vm_ext.h (`JavaVMExt` leading `functions` + `runtime_` layout); art/runtime/runtime.h (`Runtime::class_linker_`); art/runtime/class_linker.h and art/runtime/class_linker.cc (`ClassLinker::RegisterClassLoader`, `ClassLinker::class_loaders_`, `struct ClassLoaderData`); art/runtime/indirect_reference_table.h (`IndirectRefKind::kWeakGlobal = 3`, `GetIndirectRefKind`); external/libcxx/include/list (`__list_node_base` circular `__prev_`/`__next_` sentinel and `__size_alloc_`).
- Applicability: Android 10–17 processes running on ART where `libart.so` is mapped and `PipeMemoryReader` is available.
- Visibility limits: OEM ROMs (such as Xiaomi MIUI/HyperOS) and apps that legitimately instantiate dynamic plugin, GMS, or WebView `ClassLoader` instances add framework loaders while keeping them reachable from JVM chains, so raw-count warnings use a conservative `> 16` threshold; future ART builds that alter `std::list<ClassLoaderData>` or produce ambiguous list candidates fail closed and report the method as unavailable (`SUPPORT`) rather than clean.
- Result states: clean (`2..16` with `< 4` detached), warning (`> 16` raw count alone or `>= 4` uncorroborated detached ART loaders), detected (`>= 4` detached ART loaders corroborated by a suspicious JVM loader token), unavailable.
- Interpretation: an above-threshold raw ART ClassLoader count (`> 16`) or an uncorroborated detached count gap (`>= 4`, including `>= 8`) stays `WARNING` because clean hosts can retain legitimate OEM/plugin DEX loaders in off-chain caches not reachable from app/system/thread roots; only detached loaders corroborated by a suspicious JVM loader token escalate to `DANGER`; failure to uniquely verify `ClassLinker::class_loaders_` stays `SUPPORT` and marks aggregate report and signal-summary coverage as reduced.

### Packages and module metadata

- Observable signal: installed framework and module manager packages, and xposedmodule metadata in installed apps.
- Producing subsystem: PackageManager.
- Mechanism: modules declare themselves through manifest metadata.
- References: frameworks/base core/java/android/content/pm/PackageManager.java; capability/packageinventory/EVIDENCE.md.
- Applicability: needs package visibility.
- Visibility limits: without QUERY_ALL_PACKAGES, filtering hides most packages, which is reported.
- Result states: found, clean, restricted.
- Interpretation: packages alone are softer residue than runtime signals.
- Optional legacy Binder timing and server observations retain their individual support rows and positive evidence, but an unimplemented optional protocol alone does not reduce the core detector's coverage verdict.
