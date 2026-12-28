# LSPosed evidence record

Status: reviewed

The LSPosed detector asks whether an Xposed-style framework (LSPosed, EdXposed, LSPatch and similar) is active in this process or installed on the device. Runtime signals in this process are direct evidence; package and policy signals are corroboration.

## Signals

### Runtime classes, loaders and bridge state

- Observable signal: Xposed, libXposed and LSPosed classes reachable from app and boot class loaders, including the generated `xposed.dummy.XResourcesSuperClass` and `xposed.dummy.XTypedArraySuperClass` resource-hook parents, suspicious ClassLoader chains, and live XposedBridge fields.
- Producing subsystem: ART class loading in this process.
- Mechanism: the framework injects its bridge classes into the app's class loader hierarchy and keeps hook state in static fields. During `Startup.initXposed()`, `XposedBridge.initXResources()` builds an in-memory DEX for the two `xposed.dummy` parent classes and inserts its loader into the framework class-loader parent chain.
- References: [Android Developers `Class.forName(String, boolean, ClassLoader)`](https://developer.android.com/reference/java/lang/Class#forName%28java.lang.String,%20boolean,%20java.lang.ClassLoader%29) documents the probe's loader-specific class lookup. [LSPosed v1.9.2 `Startup.initXposed`](https://github.com/LSPosed/LSPosed/blob/v1.9.2/core/src/main/java/org/lsposed/lspd/core/Startup.java#L76-L83), [`XposedBridge.initXResources`](https://github.com/LSPosed/LSPosed/blob/v1.9.2/core/src/main/java/de/robv/android/xposed/XposedBridge.java#L84-L125), and [`ResourcesHook.buildDummyClassLoader`](https://github.com/LSPosed/LSPosed/blob/v1.9.2/core/src/main/jni/src/jni/resources_hook.cpp#L120-L141) establish the generated class names and loader chain. Discovery only for the remaining class names, loader names, and fields.
- Applicability: every release the frameworks support.
- Visibility limits: reflection on hidden fields can be blocked; frameworks can rename classes. Resource hooks can fail during initialization on an individual process, so these two classes are not guaranteed to be observable even when another runtime signal identifies the framework.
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

- Observable signal: a fixed package shell-command argument error containing a legacy hook fingerprint, and latency ratios for the activity service's three LSPosed-family NativeTest transaction paths.
- Producing subsystem: PackageManager shell command dispatch and Binder transaction handling.
- Mechanism: the expected missing-argument exception supplies a response control for the server-side stack observation. Timing reproduces NativeTest InitTransactions: 20 complete rounds, each with 100 synchronous calls for the control and each of three LSPosed-family targets, using action 2 and the original parcel fields. JNI resolves ServiceManager, Parcel and IBinder methods once, prepares fresh parcels for every batch, retains references for the collection, and invokes IBinder.transact using the original batch clock and payload. Service lookup and Kotlin cancellation/frame callbacks are outside the timed loop; a native CLOCK_MONOTONIC check before each transaction and after the batch prevents starting another call after deadline expiry. This check adds small measured overhead. An in-flight synchronous call cannot be interrupted. Actual Choreographer frame callbacks separate rounds, adapting the original EGL render-loop separation to the dashboard without blocking its UI thread; this is not the identical NativeActivity rendering workload. Only the Binder timing phase runs exclusively against participating scans; preceding and following probes use ordinary shared admission. The SDK Detector.run entry point participates in the same gate. The gate does not stop independent background activity or an already in-flight Binder call after its deadline. Per-round raw elapsed nanoseconds are retained in the report. The direct bridge probes remain independent. Sui now owns a distinct sampler and control; only the generic JNI timing backend and exclusive scan scheduling are shared.
- References: frameworks/base `5dc587ee35be`, core/java/android/os/Binder.java, services/core/java/com/android/server/pm/PackageManagerShellCommand.java; frameworks/libs/modules-utils `a11fa5c`, BasicShellCommandHandler; inspected LSPosed-Irena `0c2a7798` and Sui `2d81fb2` bridge handlers. NativeTest-publish checker.cpp (FindSystemServer, FindTransactions) supplies the legacy markers and thresholds, not an AOSP guarantee.
- Applicability: server observation on Android 13–17; timing requires an accessible activity Binder. Both handled and unhandled replies are timed; the response is not required to be unhandled.
- Visibility limits: hidden APIs, service visibility, synchronous Binder deadlines and scheduling noise. The original action-2 workload is used. GET_BINDER handling may change remote state; SR and Pumpcin contracts are not verified independently. Each scan starts a fresh sample; an incomplete round or a failed/expired scan is not carried across scans.
- Result states: server expected response without marker, marker present, unavailable or unsupported; timing above threshold (>1.4 for LSPosed, SR and Pumpcin), below threshold, partial coverage, unavailable.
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
- Heap capture: the app's NativeActivity captures the keyword probe after existing early mount/virtualization probes but before the feature's Java class/package probes. The process-local early snapshot is first-write-wins and stays separate from the **fresh runtime Heap scan on every report**. Missing early capture and early capture failure are distinct states; either way the runtime scan still runs. Maps are still sampled at the original later point in the repository scan. Every Early Heap hit is at least WARNING; Runtime Heap is retained strictly as diagnostic evidence and never emits an alert. An Early hit is promoted to DANGER only with trusted independent in-process evidence. SDK hosts not launched through NativeActivity have no early snapshot and report reduced coverage rather than clean coverage. Reports identify the phase, matching keyword, sample window, region-relative byte offset, bounded `org.lsposed.*` / `de.robv.android.xposed.*` identifier when present, and whether an adjacent startup-argument prefix was observed. No arbitrary adjacent heap bytes are exported. A prefix such as `--nice-name=` is an unverified clue, not authenticated Zygote provenance.
- Heap limitations: a raw Dalvik region byte match does not distinguish a reachable Java object, an abandoned allocation, a string inherited from the platform Zygote, or this app's own detector strings. Early sampling excludes the feature's subsequent Java probes, but not Android's startup initialization or prior Zygote residue. Heap scanning includes ART's `dalvik-free list large object space` mapping and scans resident pages in 64 KiB chunks with 128-byte overlap under a shared **32 MiB per-phase resident-read budget**. To avoid regressing the old detector when pages are nonresident or the resident budget is exhausted, the first six regions matching the **original** candidate predicate retain the old head/middle/tail windows, even if newly included free-list mappings occur earlier (at most an additional 4.5 MiB per phase); those fallback reads can fault nonresident pages. `mincore()` avoids faulting pages during the resident sweep only. Neither full virtual-memory coverage nor object ownership is claimed. Reported resident-read bytes and resident coverage describe the resident sweep, not the additional legacy-window reads. The report transports mapped/resident/read byte counts, budget exhaustion and resident-coverage completeness separately for Early and Runtime. Incomplete or absent coverage metadata cannot become a green Heap Clean. Keyword patterns remain unchanged; Early positives produce WARNING (or independently corroborated DANGER), while Runtime positives are diagnostic-only.
- Heap transport: a dedicated `HEAP_MATCH` record carries trace index, keyword, bounded identifier, region, phase, resident-read sample position, offset and argument-like flag separately from the legacy four-field `TRACE` display text. The independent `EARLY_HEAP_CAPTURED/AVAILABLE/HITS/SCANNED` and `EARLY_HEAP_MATCH` records transport the startup capture, along with `*_HEAP_MAPPED_BYTES`, `*_HEAP_RESIDENT_BYTES`, `*_HEAP_READ_BYTES`, `*_HEAP_BUDGET_EXHAUSTED` and `*_HEAP_COVERAGE_COMPLETE`. Kotlin preserves both structured samples in the report; Early matches produce one WARNING (or corroborated DANGER), while Runtime matches remain structured diagnostic traces and are never converted into detection signals. Missing or malformed metadata does not infer fields from display text or remove raw hit counts.
- Heap interpretation: `collectHeapSnapshot()` runs before the feature's Java probes, while `collectMapsSnapshot()` runs at the original later position; their results are combined without rescanning or overwriting Heap. The domain evaluator compares bounded keyword/identifier/region signatures across phases, but matching signatures cannot authenticate the originating object or Zygote. **Early Heap hits are WARNING**, including bare `lsposed`, `org.lsposed`, or known LSPosed package/process identifiers. **Runtime-only hits do not raise the LSPosed verdict**, although their evidence remains visible in the diagnostic detail. A DANGER Class, Bridge Field, Hook Callback or Native Maps observation from this process corroborates Early Heap and promotes that signal to DANGER. Binder bridge responses describe system-side services and are **not** corroboration of this app's own Heap; they retain their original standalone severity. **Runtime-only is diagnostic and remains outside detection signals**, including when another independent probe reports DANGER; independent probes keep their own severity. The `CORROBORATED_RUNTIME` diagnostic means a separate signal co-occurs, not that runtime Heap byte provenance is established. Manager package, logcat and policy-only findings do not corroborate current-process Heap injection. The scan, method, evidence-detail and header layers share the assessment; this heuristic is pending matched-device controls.
- Heap identifier diagnostics: a single resident Dalvik region can contain several unrelated tokens. Retain the first raw match and up to six distinct, complete, bounded LSPosed/Xposed-family identifiers from that region; keep their true offsets separate and never infer a package name from a naked `lsposed` keyword. `HEAP_HITS` counts matched regions, while the `HEAP_MATCH` and `EARLY_HEAP_MATCH` records expose independently observed evidence entries. UI presents complete candidate identifiers directly, marks unqualified keywords as incomplete, and never prints adjacent arbitrary Heap memory. These details remain visible: Early Heap produces a warning signal, while Runtime Heap only provides context without contributing to warning or danger totals.
- Evidence severity: installed managers and manifest-declared modules remain WARNING. Generic root-policy edges (`system_server execmem`, Magisk Binder, KernelSU file read) remain WARNING on the LSPosed card; trusted LSPosed-specific `lsposed_file` rules remain DANGER and untrusted LSPosed-specific reports WARNING. Logcat known tags and `zygisk*` tag prefixes retain the original DANGER rule, while ordinary pattern-only matches remain WARNING. Unavailable/partial scans are still INFO because no detection was made. Logcat prefix DANGER denotes this detector's configured severity, not independently authenticated injection in the current process.
- References: capability/selinuxpolicy/EVIDENCE.md for the oracle; kernel/common Documentation/filesystems/proc.rst for maps. Discovery only for the LSPosed rule names and library names.
- Applicability: the maps and heap probes need libduckdetector.
- Visibility limits: an untrusted oracle is reported at lower confidence; unreadable maps reduce coverage.
- Result states: rule present, untrusted, detected, unavailable.
- Interpretation: a trusted LSPosed rule is danger, an untrusted one at most warning; maps hits are danger.

### ART ClassLinker registered ClassLoader list

- Observable signal: bounded counts of ART ClassLinker registry entries and ClassLoader objects reachable by walking app/system/thread context-loader parent chains, including their positive count difference; not the identities or number of hidden loaders.
- Producing subsystem: ART ClassLinker::class_loaders_ and JVM-visible ClassLoader instances.
- Mechanism: ART registers loaders with associated ClassTable data using a weak-global reference. The JVM scan follows parent links from selected roots, a different and non-exhaustive set. A positive difference is therefore a heuristic census gap. The native probe checks list links, size and payload, then requires the same node sequence and valid payloads on a second walk; this reduces transient false snapshots but cannot replace ART's private classlinker_classes_lock_.
- References: AOSP art/runtime/jni/java_vm_ext.h, runtime/runtime.h and runtime/class_linker.h/.cc (ClassLinker::RegisterClassLoader, classlinker_classes_lock_, GC cleanup); external/libcxx/include/list.
- Applicability: Android 10–17 processes where ART's private layout matches the validated structure and a fault-safe pipe read is available.
- Visibility limits: dynamic plugins, WebView and OEM injected classes can increase legitimate counts. The bounded walk supports 1–256 entries; above the read budget, ambiguous or unstable candidates report unavailable rather than a clean negative. The JVM and ART scans run near one another but are not an atomic snapshot.
- Result states: INFO for a positive ART/JVM count gap (diagnostic only), WARNING for a raw ART count above 16, unavailable (SUPPORT) when ART observation fails. Independently suspicious JVM loader tokens retain their own severity.
- Interpretation: ART/JVM count gaps compare non-equivalent sets and do not contribute WARNING/DANGER signals, even when another probe reports a positive. Display the gap without claiming hidden ClassLoaders. A high raw ART count remains a separate review heuristic. SUPPORT reduces aggregate LSPosed coverage but does not erase positive evidence from other probes.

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

### Cold-start I/O comparison

- Observable signal: three paired ordinary and isolated cold starts. The three isolated write counts set the local baseline for the ordinary counts. [@longze777](https://github.com/longze777) proposed the paired startup comparison.
- Producing subsystem: Zygote specialization, framework and app startup work, and Android Common Kernel task I/O accounting. The process entry aggregates thread-group activity. The counts have no caller, destination or IPC identity.
- Mechanism: the [shared helper capability](../../capability/helperprocess/EVIDENCE.md#paired-startup-counters) binds three differently named isolated instances and the same ordinary component across three pairs. Each scan epoch shares one batch with Zygisk. LSPosed uses the syscall counts only. Both services sample at the beginning of `Service.onCreate`, before the result request. This is later than the minimal APK's first library load. The ordinary service uses a private process. The isolated service uses the system zygote. Check process name, isolation, UID relationship, start request time, PID and parent. Unbind and wait for Binder death before the next pair. The collection budget is fifteen seconds.
- References: The NIST Engineering Statistics Handbook describes [rank sums and ties](https://www.itl.nist.gov/div898/handbook/prc/section3/prc35.htm) and [box plot fences](https://www.itl.nist.gov/div898/handbook/eda/section3/boxplot.htm). Android references include [service attributes](https://developer.android.com/guide/topics/manifest/service-element), [Android 15 ActiveServices](https://android.googlesource.com/platform/frameworks/base/+/android-15.0.0_r1/services/core/java/com/android/server/am/ActiveServices.java#881), [ActivityThread](https://android.googlesource.com/platform/frameworks/base/+/android-15.0.0_r1/core/java/android/app/ActivityThread.java#7206), [Zygote](https://android.googlesource.com/platform/frameworks/base/+/android-15.0.0_r1/core/jni/com_android_internal_os_Zygote.cpp#2053), [ACK procfs](https://android.googlesource.com/kernel/common/+/dd9c02ccfe27/fs/proc/base.c), [read/write accounting](https://android.googlesource.com/kernel/common/+/dd9c02ccfe27/fs/read_write.c) and [prctl](https://android.googlesource.com/kernel/common/+/dd9c02ccfe27/kernel/sys.c).
- Applicability: the collection scope is Android 15 ARM64, kernel 6.6 and the default Application. The available calibration covers non-debuggable hosts on the Google APIs r9 image with fingerprint `google/sdk_gphone64_arm64/emu64a:15/AE3A.240806.043/12960925:userdebug/dev-keys` and kernel release `6.6.30-android15-8-gdd9c02ccfe27-ab11987101-4k`. Other eligible hosts show raw measurements and the median paired write difference with no matched reference. Outside collection scope the optional method is unsupported.
- Visibility limits: on the tested build `task_dump_owner` assigns the 0400 entry to root for non-dumpable processes. The dedicated helpers temporarily set dumpability to 1 only around opening their own file when the original value was 0. They restore it before reading and exit if restoration fails. This briefly changes access for otherwise eligible observers of that helper. No host-wide profiling flag or main-process change is required. Missing kernel accounting, permission failures, process reuse, timeouts and invalid counters limit coverage.
- Result states: review requires all three ordinary write counts to exceed every projected value and the upper box plot fence. Three paired gaps within the observed disabled range are an informational non-match. Mixed or borderline results, zero interquartile range and unmatched calibration are inconclusive. Collection failures and invalid or partial data are unavailable. Only a review contributes one warning. Reads are diagnostic.
- Normal-reference panel: the 60 raw write differences in `StartupIoCalibration.kt` come from ten cold pairs per condition with LSPosed disabled. The conditions were stock, Magisk without Zygisk, Magisk built-in, Zygisk Next, ReZygisk and NeoZygisk. Use equal weights. Keep repeated values. The shipped data stay fixed. Runtime observations never train or persist a new baseline.
- Interpretation: OEM startup, other instrumentation and host code can alter both roles. The comparison cannot identify an IPC exchange, attribute activity to one provider or establish injection. It never promotes heap evidence. An informational result cannot exclude LSPosed.
- Statistical limits: the projected values reuse observations. They are dependent, so the normalized Mann–Whitney U describes rank separation only. It supplies no p-value, confidence level or false-positive rate. An isolated process may itself be affected. The additive model deliberately retains both live and historical variation and can lose sensitivity on noisy devices.

#### Live reference and descriptive ranks

For each isolated write count `Iᵢ` and each historical disabled difference `Dⱼ`, project `Iᵢ + Dⱼ`. These 180 values describe possible ordinary counts, including work that ordinary processes already did on the unmodified image. Compute Q1, median and Q3 by linear interpolation at `p × (n − 1)`. The upper fence is `Q3 + 1.5 × (Q3 − Q1)`. Compare each actual ordinary count to each projection. The rank score is `(wins + ties / 2) / 540`. A tie prevents complete separation.

For example, isolated counts [20, 20, 20] yield an upper fence of 28.5 and a projected maximum of 29. Ordinary counts [34, 34, 34] clear both. With the same three paired differences of 14 and isolated counts [20, 24, 28], the fence rises to 44.5. The corresponding ordinary counts [34, 38, 42] are inconclusive.

#### Android 15 AVD comparison

Google APIs ARM64 r9, build `AE3A.240806.043/12960925`, enforcing SELinux. Each AVD ran a single provider. The standalone configurations disabled Magisk’s built-in Zygisk. Toggle LSPosed 2.2.3 (7982), reboot, and verify system-server connection, safe mode off and zero installed Xposed modules for each enabled run. Compare the same non-debuggable APK across conditions. Inspect the three raw pairs, quartiles, fence and rank counts in the LSPosed method details.

The initial calibration run used nine cold pairs per condition. Its medians and ranges are shown below. The normal panel uses later ten-pair controls collected with the integrated repository scan. The last column describes only the Zygisk configuration method.

| Configuration | LSPosed disabled or absent | LSPosed enabled | Configuration evidence |
| --- | --- | --- | --- |
| Original image | 5 (3–8) | — | None |
| Magisk 31.1 only | 6 (4–6) | — | None |
| Magisk 31.1 built-in | 5 (3–6) | 14 (13–15) | Bridge prefix |
| Zygisk Next 1.5.3 (880) | 5 (5–6) | 14 (13–16) | File lock |
| ReZygisk 1.0.0 (515) | 5 (4–6) | 13 (12–15) | Socket write |
| NeoZygisk 2.4 (289) | 5 (4–6) | 13 (11–14) | Socket write |

The LSPosed-disabled medians shown above are historical summaries. The live comparison uses the later 60 individual disabled differences. There is no physical-device calibration.

#### Three-pair validation

Fresh AVD runs used a non-debuggable APK and AndroidJUnitRunner. Each condition ran the paired probe three times and then ran the full LSPosed repository once. Each comparison used three cold pairs. A separate calculation from the raw logs reproduced the quartiles, fence, win and tie counts, and outcomes for all 40 comparisons. The values below describe the startup method alone. Other signals retain their own grading.

| Condition | LSPosed disabled or absent | LSPosed enabled | Range of dynamic upper boundaries (ordinary syscw) |
| --- | --- | --- | --- |
| Original image | 4 no match | — | 26 |
| Magisk only | 4 no match | — | 25–27 |
| Magisk built-in | 4 no match | 4 review | 30–31 |
| Zygisk Next | 4 no match | 4 review | 33–34 |
| ReZygisk | 4 no match | 4 review | 28–30 |
| NeoZygisk | 4 no match | 4 review | 29–32 |

The boundary is the greater of the projected maximum and the upper fence. It is in absolute ordinary-process calls. The calibration and validation share one system image. These repeated runs do not measure accuracy on independent devices.

After adding the median and explicit boundary to the method details, a further Zygisk Next check on the final host APK gave four reviews with LSPosed enabled and four non-matches with it disabled. Its 24 pairs are separate from the table.
