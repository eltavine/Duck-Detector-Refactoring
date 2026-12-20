# Card integrity and verdict consistency architecture

DuckDetector pairs each detector scan with local runtime and state-consistency diagnostics across native, scan, presentation, UI, notification, and export layers. All outputs remain proportional diagnostic evidence: an observation merits review and never by itself proves who modified a process or that a device is globally "secure" or "compromised".

## Defense-in-depth stack

### 1. Name-free `Executable.artMethod` enumeration and R8 obfuscation

- `self_art_method_integrity_jni.cpp` enumerates declared constructors and methods of each audited `Class<*>` via `Class.getDeclaredConstructors()` and `Class.getDeclaredMethods()`, skipping abstract methods (`kAccAbstract`) and already-verified native JNI anchors, and deduplicating `jclass` references with `IsSameObject`.
- Because native inspection no longer resolves `DetectorStatus` getters or `DetectorHeadline` methods by un-obfuscated string names, `app/proguard-rules.pro` removes all `DetectorStatus`, `DetectionSeverity`, `InfoKind`, and `* implements DetectorHeadline` keep rules. Release builds retain full R8 obfuscation for status and card model classes while keeping only `ArtMethodAnchor`, `NativeArtMethodIntegrityBridge`, and `NativeWitnessBridge` JNI symbols (mirrored in `sdk/runtime/consumer-rules.pro`).
- `NativeArtMethodIntegrityBridge.auditSelfArtMethods(...)` automatically prepends `DetectorStatus`, `NativeArtMethodIntegrityBridge`, and `NativeWitnessBridge`; `CardIntegrityAudit` appends `CardIntegrityAudit` and `StackIntegrityGuard` alongside the detector's card model and view model classes.

### 2. Hardened ART method and mapping verification

- **Calibration integrity (`FLAG_CALIBRATION_TAMPERED`)**: Native calibration verifies all four anchor return values (`1`, `2`, `101`, `202`) and runs Track B checks on managed anchors plus Track A checks on native anchors. Tampered calibration values or anomalous anchor entry points report `FLAG_CALIBRATION_TAMPERED` rather than collapsing silently into `FLAG_UNSUPPORTED`.
- **`declaring_class_` consistency (`FLAG_DECLARING_CLASS_MISMATCH`)**: Non-synthetic declared executables on a class must share a consistent `declaring_class_` reference in their `ArtMethod` snapshot, surfacing relocated or surrogate `ArtMethod` pointers.
- **JIT-cache compiler flag contradiction (`FLAG_JIT_COMPILER_CONTRADICTION`)**: Per AOSP ART (`art/runtime/jit/jit.cc`), `JitCodeCache` skips methods marked `kAccCompileDontBother` and deoptimization resets `entry_point_` to the interpreter bridge. Managed methods carrying `kAccCompileDontBother` (excluding `kAccIntrinsic` and precompiled aliases) whose `entry_point_` resolves inside a valid JIT cache are flagged for review, surfacing LSPlant-style JIT-cache trampoline hooks.
- **Writable executable targets and ABI address normalization (`FLAG_WRITABLE_EXEC_MAPPING`)**: `/proc/self/maps` is read via raw syscalls (`__NR_openat` / `__NR_read` / `__NR_close`). Writable executable (`rwx`) mappings are flagged even when carrying a spoofed JIT cache name. Lookup addresses normalize AArch64 Top-Byte Ignore (TBI) tags and ARM32 Thumb bit-0 indicators, and `dladdr` symbols are accepted only when `dli_saddr` matches the normalized entry address exactly.
- **Framework and bridge coverage**: Track A audits `ArtMethodAnchor.anchorNativeA/B`, `NativeArtMethodIntegrityBridge.nativeAuditSelfArtMethods`, and all seven `NativeWitnessBridge.native*` methods (allowing ART lazy-JNI stubs in `libart.so` where applicable). Track B audits `ClassLoader.loadClass(String)` / `loadClass(String, boolean)`, `Class.getDeclaredConstructors/Methods`, `Thread.getAllStackTraces`, and `@FastNative Field.set`.
- **Observation precedence**: `CardIntegrityAudit` evaluates collected ART observations before `FLAG_PARTIAL` so partial target coverage can never mask a detected indicator (`"Review (partial coverage)"` vs `"Review"`).

### 3. Hardened thread stack audit (`StackIntegrityGuard`)

- Expands the legitimate runtime ignore list with OEM, GMS, and WebView namespaces (`miui.`, `com.miui.`, `com.samsung.`, `com.sec.`, `com.oplus.`, `com.coloros.`, `com.huawei.`, `com.hihonor.`, `org.chromium.`, `com.google.android.gms.`, `com.google.android.webview.`).
- Prioritizes non-system/unknown thread names ahead of known Android/ART/Coroutines/OkHttp threads before applying the `MAX_NAMES = 512` resolution bound, reducing the chance of injected worker threads being truncated out.
- Flags `frame.isNativeMethod` on DuckDetector pure-Java/Kotlin core/integrity packages and `java.lang.ClassLoader.loadClass` via `unexpectedNativeFrames`, reported as counts only without leaking raw stack frames or thread names into shared exports.

### 4. Native witness ledger, `VerdictClaim`, and non-`DetectorStatus` consistency

- **`NativeWitnessLedger` (`witness_ledger.cpp`, `witness_crypto.cpp`)**: Maintains a mutex-guarded, per-process ephemeral 256-bit key (`K_session`) and `session_id` drawn from `__NR_getrandom` (with no weak PRNG fallback). Native detectors record opaque detector-key severity floors monotonically per epoch; `earlypreload` latches confirmed preload findings across epochs; `memory` records self-text integrity tampering (`RECONCILE_SELF_TEXT_TAMPERED`).
- **`VerdictClaim` & `VerdictConsistencyVerifier`**: Each completed scan builds an immutable `VerdictClaim` holding primitive `PackedVerdict`, `ScanEpoch`, canonical SHA-256 report digest (`CanonicalReportDigest`), and a domain-separated HMAC-SHA256 tag (`DUCK_CLAIM_V1`) produced via `VerdictSealPort` / `NativeVerdictSealPort`.
- **`DetectorStatus` constructor canary**: `VerdictConsistencyVerifier.isDetectorStatusConstructorConsistent()` constructs all five `DetectorStatus` variants (`DANGER`, `WARNING`, `INFO/ERROR`, `INFO/SUPPORT`, `ALL_CLEAR`) and checks exact `severity` and `infoKind` preservation in `verifySummary`, `verifyExport`, `evaluateOverview`, and `DashboardReportRenderer`, surfacing `DetectorStatus.<init>` interception as `MISMATCH_STATUS` (`detector_status_contract`).
- **Pre-`describe()` domain-to-card verdict cross-check**: `Detector.packedDomainVerdict(report)` computes raw primitive `Int` codes (`1..5`) directly over domain report fields across all 22 detectors without invoking `DetectorStatus`. Both `CardDetectorViewModel` and `TeeViewModel` capture `domainPacked` **before** calling `describe()` / `map()` and bind it into `VerdictClaim.packedVerdict`, flagging `MISMATCH_STATUS` whenever post-mapping card status or exported severity disagrees with the domain verdict.
- **Standard and TEE parity**: Both `CardDetectorViewModel` and `TeeViewModel` seal claims on completion, invoke `CardAudit`, publish typed `CardAuditOutcome` flags into `DetectorSummary`, and verify raw detector exports before appending audit or integrity-mismatch blocks.
- **Decoupled UI and notifications**: `ConsistencyReport` carries no `DetectorStatus` reference. `DashboardOverviewCard` and `ScanProgressNotificationFormatter` derive tones, icons, headlines, and integrity review notes from `OverviewVerdict` and `ConsistencyReport` rather than `overview.status`. `DashboardReportRenderer` adds an `[INTEGRITY VERIFICATION]` block whenever `ConsistencyReport.hasTamperEvidence` is true or overview/detector reports exhibit split-brain (`OverviewVerdict.OK` alongside `DANGER`/`WARNING` detector reports), while leaving clean golden exports byte-identical.

### 5. Native-rasterized seal strip and export envelope

- `NativeIntegritySealStrip` renders a compact, theme-matched rounded pill badge directly from `witness_seal_render.cpp` (anti-aliased status dot and centered 8-hex short tag; widened for `MISMATCH <8-HEX>`), keyed by numeric `stateCode` (`0` = OK, `1` = WARN/audit review, `2` = MISMATCH, `3` = UNAVAILABLE, plus `0x100` dark-theme bit masked out during tag derivation) and `mismatchCount`, bypassing `DetectorStatus` completely.
- `NativeVerdictSealPort.appendExportEnvelope` passes the theme-agnostic `(epochId, stateCode, mismatchCount)` tuple to `NativeWitnessBridge.sealExportEnvelope(...)`, appending `[WITNESS VERIFICATION ENVELOPE]` containing `session_id`, `epoch_id`, matching `seal_short_tag`, `report_sha256`, native witness records, and domain-separated `hmac_sha256` (`DUCK_EXPORT_V1`). When the native library is unavailable, the exported report bytes pass through unchanged.

## Interpretation and source constraints

| Observation | Source and limits |
| --- | --- |
| Method identity | The [JNI specification](https://docs.oracle.com/en/java/javase/21/docs/specs/jni/functions.html#toreflectedmethod) converts method IDs to reflection objects. ART can [encode IDs as indices](https://android.googlesource.com/platform/art/+/refs/tags/android-15.0.0_r1/runtime/jni/jni_id_manager.cc). Only the runtime's [Executable field](https://android.googlesource.com/platform/libcore/+/refs/tags/android-16.0.0_r1/ojluni/src/main/java/java/lang/reflect/Executable.java) populated by [ART](https://android.googlesource.com/platform/art/+/refs/tags/android-16.0.0_r1/runtime/mirror/executable-inl.h) supplies a candidate address. A missing or [restricted non-SDK field](https://developer.android.com/guide/app-compatibility/restrictions-non-sdk-interfaces) leaves this check unsupported. |
| Snapshot coverage | Four aligned, equally spaced anchors must agree on the native dispatch slot, access flags, declaring class, and executable entry points. The two pointer-sized fields are at the end in [Android 10](https://android.googlesource.com/platform/art/+/refs/tags/android-10.0.0_r1/runtime/art_method.h) and [Android 16](https://android.googlesource.com/platform/art/+/refs/tags/android-16.0.0_r1/runtime/art_method.h). These are private implementation details. The [pipe reader](../../core/native/src/main/cpp/common/pipe_memory_reader.h) requires a complete copy before inspection. The [Android 15 6.6 pipe implementation](https://android.googlesource.com/kernel/common/+/refs/heads/android15-6.6/fs/pipe.c) can fail or return a short count. Snapshots across methods and mappings are not atomic. |
| JNI target mismatch | The resolved native anchors, the audit bridge, and the witness bridge have known entry addresses. A mismatch is local to this build and process. JNI lookups must clear [pending exceptions](https://developer.android.com/training/articles/perf-jni#exceptions) before further lookups. [R8 rules](../../app/proguard-rules.pro) preserve only the [anchor and JNI bridge symbols](https://developer.android.com/topic/performance/app-optimization/jni-keep-rules). |
| Managed target | An unexpected native bit, generic JNI entry, named library match, `declaring_class_` mismatch, writable executable mapping, or anonymous executable target is an observation. Ordinary managed methods can store metadata in the data slot; only methods marked native have their data slot checked as a JNI target. [Bionic dladdr](https://android.googlesource.com/platform/bionic/+/refs/tags/android-16.0.0_r1/linker/linker.cpp) can return library information without a symbol, so a stripped symbol can hide a match. |
| Compiler flags | [Android 11](https://android.googlesource.com/platform/art/+/refs/tags/android-11.0.0_r1/libdexfile/dex/modifiers.h) and [Android 16](https://android.googlesource.com/platform/art/+/refs/tags/android-16.0.0_r1/libdexfile/dex/modifiers.h) reuse runtime flags. Intrinsic and possible precompiled aliases are excluded. Repeated compiler flags alone never cause a finding. |
| JIT mappings | [ART](https://android.googlesource.com/platform/art/+/refs/tags/android-15.0.0_r1/runtime/jit/jit_memory_region.cc) uses named memfd caches and an anonymous fallback. [MemMap](https://android.googlesource.com/platform/art/+/refs/tags/android-16.0.0_r1/libartbase/base/mem_map.cc), [memfd](https://android.googlesource.com/kernel/common/+/refs/heads/android15-6.6/mm/memfd.c) and [procfs](https://android.googlesource.com/kernel/common/+/refs/heads/android15-6.6/fs/proc/task_mmu.c) determine visible names. Exact read-execute JIT names suppress the generic anonymous indicator, whereas writable-executable (`rwx`) mappings are always flagged regardless of name. |
| Stack class resolution | [Thread snapshots](https://developer.android.com/reference/java/lang/Thread#getAllStackTraces()) can be empty or taken at different times. [ART](https://android.googlesource.com/platform/art/+/refs/tags/android-16.0.0_r1/runtime/thread.cc) supplies frame names and native flags. [Class.forName](https://android.googlesource.com/platform/libcore/+/refs/tags/android-16.0.0_r1/ojluni/src/main/java/java/lang/Class.java) resolves names without initialization through the audited loader. Unresolved names, denied access, linkage failures, empty stacks, and unexpected native frames are counted separately. Non-system threads are inspected ahead of the 512-name bound. Only counts leave the sampler. |

The app serializes blocking card observations on a [limited dispatcher](https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines/-coroutine-dispatcher/limited-parallelism.html). Each card samples independently, cancellation propagates, and `ScanSessionRunner` publishes the model, claim, and audit together only for the newest request.

## Threat-model boundaries

These mechanisms raise the cost of Java/ART verdict tampering and detect inconsistencies across layers; they do **not** create an unbreakable or tamper-proof environment.

| Tier | Adversary capability | Expected observability and limits |
| --- | --- | --- |
| **Tier A** | Java/ART method hooking on status, headline, or card getters (e.g., Xposed/LSPosed hooking `DetectorStatus.<init>` or card models) | High-signal local evidence via name-free `ArtMethod` inspection, `VerdictClaim` status/digest verification, native witness floor reconciliation, non-`DetectorStatus` overview/notification rendering, and native seal pixels. |
| **Tier B** | Post-scan UI state modification or plain-text report editing outside native code | Observable via `VerdictConsistencyVerifier`, overview/report split-brain detection, and `[WITNESS VERIFICATION ENVELOPE]` SHA-256 / HMAC mismatch against the on-screen `SEAL` short tag. |
| **Tier C** | Native PLT/inline hooking of JNI bridges or `libduckdetector.so` `.text` | Partially observable via Track A JNI pointer checks, `rwx` / suspicious mapping checks, and `memory` self-text verification (`RECONCILE_SELF_TEXT_TAMPERED`), subject to race windows and hooks that simultaneously alter the audit path. |
| **Tier D** | Full native/process memory compromise with read/write access to `K_session` and witness state | **Out of scope** for in-process self-verification. An attacker with arbitrary native read/write in the app process can extract the ephemeral HMAC key, suppress witness ledger writes, or forge both seal pixels and export envelopes. |
| **Tier E** | Kernel, hypervisor, TEE, or custom ROM compromise | **Out of scope** for local userspace checks. A modified kernel can spoof raw syscalls (`/proc/self/maps`, `getrandom`, `process_vm_readv`), hide mappings, and falsify hardware interfaces. Only external/remote attestation can provide evidence independent of the local kernel. |

## Verification

Run the host native tests, Python architecture checkers, and Gradle unit/APK tasks:

```sh
python3 core/native/src/test/python/test_self_art_method_integrity.py
python3 core/native/src/test/python/test_witness_ledger.py
./gradlew :core:native:testDebugUnitTest :core:scan:testDebugUnitTest :core:ui:testDebugUnitTest \
  :feature:dashboard:presentation:testDebugUnitTest :feature:tee:ui:testDebugUnitTest \
  :app:testDebugUnitTest :app:assembleDebug :app:assembleDebugAndroidTest :app:assembleRelease
```

On a stock test emulator, install the Debug and Android test APKs and run the runtime instrumentation test:

```sh
adb shell am instrument -w \
  -e class com.eltavine.duckdetector.integrity.CardIntegrityRuntimeTest \
  com.eltavine.duckdetector.test/androidx.test.runner.AndroidJUnitRunner
```

Verify Release APK minification with `apkanalyzer dex packages --defined-only` and `mapping.txt` to confirm that `ArtMethodAnchor`, `NativeArtMethodIntegrityBridge`, and `NativeWitnessBridge` retain their JNI signatures while `DetectorStatus` and card model classes remain obfuscated.
