# Card integrity observations

The app adds an **ART methods** row and a **Stack class resolution** row to the export of every completed card (including TEE). Both describe diagnostic observations about the process that produced the card. A match merits review; it does not establish who changed a method or whether a detector verdict is right. Individual detector severities, findings and quick facts remain unchanged. Headless SDK scans do not run the app's `CardAudit` callback.

## Dashboard verdict consistency

After loading, the app checks the hero verdict, the four counts and highlights, and the identities and severities of the visible summary findings against the same scan. A mismatch calls `NativeFailStop.terminate()` and the existing `common::fail_stop()`. Detector detail cards, their list order and localized copy are outside this check. A consistent danger result remains visible.

This check cannot identify the cause of a mismatch or detect coordinated changes to both the inputs and outputs.

## Why there is no Java-layer witness pipeline

Client-side Kotlin integrity models (such as a `VerdictClaim` or `ConsistencyReport` object) still converge on hookable Java constructors inside the same ART process. In-process Xposed modules can rewrite those wrapper objects structurally just as cheaply as `DetectorStatus` or `DetectorHeadline` (e.g., `DuckAllPass_3.1` intercepts `ConsistencyReport.<init>` directly). Rather than maintain thousands of lines of Java-model anti-tamper boilerplate, Duck Detector keeps only high-signal native/runtime diagnostics and explicit proportional wording (`AGENTS.md §19`).

## What is checked

| Observation | Source and limits |
| --- | --- |
| Method identity | Only ART's `java.lang.reflect.Executable.artMethod` (`J`) field supplies candidate addresses (handling `kIndices` `jmethodID` encoding). Missing or restricted non-SDK access degrades to `FLAG_UNSUPPORTED`. |
| Snapshot coverage | Four aligned, equidistant anchors (`ArtMethodAnchor`) calibrate `data_`, `access_flags_`, and `entry_point_from_quick_compiled_code_`. Return-value mismatches or anomalous anchor targets report `FLAG_CALIBRATION_TAMPERED` rather than silently returning unsupported. |
| Raw-syscall `/proc/self/maps` & ABI normalization | `self_art_method_integrity_maps.cpp` reads `/proc/self/maps` via raw Linux syscalls (`__NR_openat`/`__NR_read`/`__NR_close`), preserves `writable` bits to flag `rwx` mappings (`FLAG_WRITABLE_EXEC_MAPPING`, even under spoofed `/memfd:jit-cache` names), untags AArch64 TBI top bytes, clears ARM32 Thumb bit 0, and requires exact `dladdr` `dli_saddr` equality. ART `JitMemoryRegion` prefers dual-view memfd mappings, but single-view fallback mappings (`[anon:dalvik-jit-code-cache]`) can transition `RX -> RWX -> RX` during code updates (`art/runtime/jit/jit_memory_region.cc`); a transient JIT-named `RWX` hit is re-sampled once after a brief pause against fresh `/proc/self/maps` and `ArtMethod` bytes, while persistent `RWX`, non-JIT regions, hook libraries, and failed re-samples remain flagged. |
| Native & managed checks | Owned native methods (`anchorNativeA/B`, `nativeAuditSelfArtMethods`, `nativeAuditSelfArtMethodsScoped`) verify `kAccNative`, `data_`, and `entry_point_`; an uninvoked one may hold ART's lazy JNI stub in `libart.so` or, for a class loaded from an app image, the primary boot image's JNI lookup trampoline, which is the first code in `boot.oat`'s executable section (only that address is accepted). Name-free `Executable.artMethod` enumeration audits shared/baseline classes (`DetectorStatus`, `NativeArtMethodIntegrityBridge`, `CardDetectorViewModel`/`TeeViewModel`, `DetectorSummary`, `DetectorReport`, `CardIntegrityAudit`, `StackIntegrityGuard`, plus `ClassLoader.loadClass`, `Class.getDeclaredConstructors/Methods`, `Thread.getAllStackTraces`, and `Field.set`) separately from each card's own model class. Checks `kAccCompileDontBother` + JIT-cache contradiction (`FLAG_JIT_COMPILER_CONTRADICTION`, matching AOSP `ArtMethod::IsCompilable()` by excluding `kAccIntrinsic` and API-matched `kAccPreCompiled` — `0x00200000` on API 30, `0x00800000` on API 31+ — and covering `/memfd:jit-*`, `[anon:dalvik-*jit-code-cache]`, and Linux 6.2+/Android 15+ `[anon_shmem:dalvik-*jit-code-cache]`). Raw `declaring_class_` (`GcRoot<mirror::Class>`) bytes are intentionally not compared across lock-free reads because ART CC/CMC moving GCs can relocate `mirror::Class` or lazily update `LinearAlloc` pages per page (`FLAG_DECLARING_CLASS_MISMATCH` remains reserved for bitmask compatibility). |
| Audit precedence & scoping | `CardIntegrityAudit` reports card-model observations on each detector report and caches shared runtime/stack observations once per `ScanEpoch` (exported once per dashboard report; no separate banner is rendered above the dashboard hero). `methodRow()` reports `Review (partial coverage)` when positive observations accompany `FLAG_PARTIAL`, instead of masking observations behind `Partial coverage`. |
| Stack class resolution | `StackIntegrityGuard` walks accessible `BaseDexClassLoader` `sharedLibraryLoaders`/`sharedLibraryLoadersAfter` alongside the parent chain, keeps ambiguous outside resolutions (`unverifiedOutside`) as `Inconclusive` when delegation fields cannot be read, prioritizes non-system threads ahead of the `MAX_NAMES = 512` cap, ignores legitimate OEM/GMS/WebView prefixes, and counts `unexpectedNativeFrames` on pure-Java Duck Detector frames and `ClassLoader.loadClass`. Only counts leave the sampler. |
| R8 restoration & SDK rules | Removing `DetectorStatus` and `DetectorHeadline` keep rules from `app/proguard-rules.pro` keeps core models obfuscated in Release builds. `sdk/runtime/consumer-rules.pro` preserves `ArtMethodAnchor` and `NativeArtMethodIntegrityBridge` (both static JNI entry points) for R8-enabled SDK consumers. |
| Status split-brain avoidance | `DashboardOverviewCard` and `ScanProgressNotificationFormatter` read `OverviewVerdict` and `isHighlighted` rather than `DetectorStatus` so a `DetectorStatus.<init>` hook alone cannot recolor overview/notification chrome. |

## Honest threat-model boundaries

- **Generic presentation-layer Xposed modules**: Observable via `ArtMethod` flags/entry points, `StackIntegrityGuard`, `external_elf_integrity_detector` (extended to `libduckdetector.so`), and `Feature` probes (no hardcoded module-name blacklists added).
- **Coordinated in-process ART, native Zygisk/Dobby, or root/kernel compromise**: Cannot be prevented or definitively detected from inside the same compromised device/process. Authoritative tamper-resistance for remotely verified results requires out-of-device challenge verification with hardware-backed attestation (`KeyMint`/`StrongBox`).

## Verification

Run the Python contract checks and host native fixture, then build and test:

```sh
python3 core/native/src/test/python/test_self_art_method_integrity.py
./gradlew :core:native:unitTest :core:ui:unitTest :app:unitTest \
  :app:assembleDebug :app:assembleRelease
```
