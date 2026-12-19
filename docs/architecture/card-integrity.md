# Card integrity observations

The app adds an **ART methods** row and a **Stack class resolution** row to the export of each completed standard card. Both describe the process that produced the card. A match merits review. It does not establish who changed a method or whether the detector verdict is correct. The detector's severity, findings and quick facts are unchanged. The custom TEE session and headless SDK scans do not run this app callback.

## Interpretation and source constraints

| Observation | Source and limits |
| --- | --- |
| Method identity | The [JNI specification](https://docs.oracle.com/en/java/javase/21/docs/specs/jni/functions.html#toreflectedmethod) converts method IDs to reflection objects. ART can [encode IDs as indices](https://android.googlesource.com/platform/art/+/refs/tags/android-15.0.0_r1/runtime/jni/jni_id_manager.cc). Only the runtime's [Executable field](https://android.googlesource.com/platform/libcore/+/refs/tags/android-16.0.0_r1/ojluni/src/main/java/java/lang/reflect/Executable.java) populated by [ART](https://android.googlesource.com/platform/art/+/refs/tags/android-16.0.0_r1/runtime/mirror/executable-inl.h) supplies a candidate address. A missing or [restricted non-SDK field](https://developer.android.com/guide/app-compatibility/restrictions-non-sdk-interfaces) leaves this check unsupported. |
| Snapshot coverage | Four aligned, equally spaced anchors have to agree on the native dispatch slot, access flags and executable entry points. The two pointer-sized fields are at the end in [Android 10](https://android.googlesource.com/platform/art/+/refs/tags/android-10.0.0_r1/runtime/art_method.h) and [Android 16](https://android.googlesource.com/platform/art/+/refs/tags/android-16.0.0_r1/runtime/art_method.h). These are private implementation details. The [pipe reader](../../core/native/src/main/cpp/common/pipe_memory_reader.h) requires a complete copy before inspection. The [Android 15 6.6 pipe implementation](https://android.googlesource.com/kernel/common/+/refs/heads/android15-6.6/fs/pipe.c) can fail or return a short count. Snapshots across methods and mappings are not atomic. |
| JNI target mismatch | The two resolved native anchors and the running bridge have known entry addresses. A mismatch is local to this build and process. Failed calibration cannot establish a redirect. JNI lookups must handle [pending exceptions](https://developer.android.com/training/articles/perf-jni#exceptions) before further lookups. The app's [R8 rules](../../app/proguard-rules.pro) preserve the [names and descriptors referenced from native code](https://developer.android.com/topic/performance/app-optimization/jni-keep-rules). |
| Managed target | An unexpected native bit, generic JNI entry, named library match or anonymous executable target is an observation. Ordinary managed methods can store metadata in the data slot. Only a method marked native has its data slot checked as a JNI target. [Bionic dladdr](https://android.googlesource.com/platform/bionic/+/refs/tags/android-16.0.0_r1/linker/linker.cpp) can return library information without a symbol. A stripped symbol can therefore hide a match. |
| Compiler flags | [Android 11](https://android.googlesource.com/platform/art/+/refs/tags/android-11.0.0_r1/libdexfile/dex/modifiers.h) and [Android 16](https://android.googlesource.com/platform/art/+/refs/tags/android-16.0.0_r1/libdexfile/dex/modifiers.h) reuse runtime flags. Intrinsic and possible precompiled aliases are excluded. Repeated compiler flags alone never cause a finding. |
| JIT mappings | [ART](https://android.googlesource.com/platform/art/+/refs/tags/android-15.0.0_r1/runtime/jit/jit_memory_region.cc) uses named memfd caches and an anonymous fallback. [MemMap](https://android.googlesource.com/platform/art/+/refs/tags/android-16.0.0_r1/libartbase/base/mem_map.cc), [memfd](https://android.googlesource.com/kernel/common/+/refs/heads/android15-6.6/mm/memfd.c) and [procfs](https://android.googlesource.com/kernel/common/+/refs/heads/android15-6.6/fs/proc/task_mmu.c) determine their visible names. Exact JIT names suppress the generic anonymous mapping indicator. A name cannot authenticate a mapping. Vendor naming differences can produce ambiguous results. |
| Stack class resolution | [Thread snapshots](https://developer.android.com/reference/java/lang/Thread#getAllStackTraces()) can be empty or taken at different times. [ART](https://android.googlesource.com/platform/art/+/refs/tags/android-16.0.0_r1/runtime/thread.cc) supplies a frame name. [Class.forName](https://android.googlesource.com/platform/libcore/+/refs/tags/android-16.0.0_r1/ojluni/src/main/java/java/lang/Class.java) resolves it without initialization through the model loader. This tests current name resolution. It cannot identify the executing frame's original loader. Unresolved names, denied access, linkage failures, and empty stacks are counted separately. Framework and proxy frames are filtered. The 512-name bound limits lookups and reports truncation. Only counts leave the sampler. |

The app serializes the two blocking observations on a [limited dispatcher](https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines/-coroutine-dispatcher/limited-parallelism.html). Each standard card samples independently. Cancellation propagates. The scan runner publishes the model and audit together only for the newest request. Loading a new scan clears the old audit. Unsupported calibration, unavailable collection and partial target coverage remain distinct. Partial results retain any observations already obtained.

## Verification

Run the native fixtures, then build the app and test APKs.

```sh
python3 core/native/src/test/python/test_self_art_method_integrity.py
./gradlew :core:native:unitTest :core:ui:unitTest :app:unitTest \
  :app:assembleDebug :app:assembleDebugAndroidTest :app:assembleRelease
```

On a stock test emulator, install the Debug and Android test APKs from the current build. Use the following instrumentation test. It exercises the empty baseline, a deliberately incomplete class, each catalog model and the entire array. Unsupported calibration skips the coverage assertion.

```sh
adb shell am instrument -w \
  -e class com.eltavine.duckdetector.integrity.CardIntegrityRuntimeTest \
  com.eltavine.duckdetector.test/androidx.test.runner.AndroidJUnitRunner
```

Check the Release APK separately with `apkanalyzer dex packages --defined-only` and the corresponding `mapping.txt`. Verify the four static anchor methods, the native bridge, the two status getters and the four getters on each model. A Debug-only run cannot detect removal by R8.

| Google APIs ARM64 emulator | Kernel | Debug and minified Release observations |
| --- | --- | --- |
| API 35, AE3A.240806.043, build 12960925 | 6.6.30-android15-8 | 22 model classes, zero flags on the stock image |
| API 36, BE2A.250530.026.F3, build 13894323 | 6.6.66-android15-8 | 22 model classes, zero flags on the stock image |

The Release check used a same-signature local instrumentation harness with the model names from that build's R8 mapping. The synthetic native tests cover altered inputs. Neither emulator establishes coverage on modified runtimes, physical devices, other ABIs or other ART module revisions.
