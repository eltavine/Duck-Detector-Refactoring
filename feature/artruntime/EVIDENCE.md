# ART Runtime evidence record

Status: reviewed

ART Runtime asks whether the current Android Runtime (ART) virtual machine exhibits method-level
`ArtMethod` native-flag rewriting, unexpected JDWP or `ptrace` debugger attachment, or known
instrumentation agent threads inside `/proc/self/task`. A clean result means none of the audited
framework methods carried `Modifier.NATIVE`, no debugger or non-zero `TracerPid` was observed, and
no known agent thread name surfaced in this process; it does not prove the absence of kernel-level
tracing or unmonitored Java hooks.

## Signals

### Pure-Java framework method Modifier.NATIVE audit

- Observable signal: `java.lang.reflect.Modifier.isNative(method.modifiers)` returning `true` on AOSP framework lifecycle and class-loading methods that are implemented in Java (`Application.onCreate`, `Instrumentation.callApplicationOnCreate`, `ContextWrapper.attachBaseContext`, `Activity.onCreate`, `ClassLoader.loadClass(String)`, `ClassLoader.loadClass(String, boolean)`).
- Producing subsystem: ART `ArtMethod::access_flags_` (`kAccNative = 0x0100`) exposed through `Executable.getModifiers()` and `Class.getDeclaredMethod()`.
- Mechanism: AOSP declares these lifecycle and class-loading methods in Java bytecode without the `native` keyword. Method-hooking frameworks that redirect execution through `entry_point_from_jni_` (such as YAHFA, SandHook, Pine, and Epic) mutate `ArtMethod::access_flags_` in memory to set `kAccNative`, which `Executable.getAccessFlags()` surfaces to Java reflection as `Modifier.NATIVE`.
- References: AOSP `art/runtime/art_method.h` (`kAccNative` and `GetAccessFlags`), `frameworks/base/core/java/android/app/Application.java` (`onCreate`), `frameworks/base/core/java/android/app/Instrumentation.java` (`callApplicationOnCreate`), `frameworks/base/core/java/android/content/ContextWrapper.java` (`attachBaseContext`), and `libcore` / `frameworks/base` `ClassLoader.loadClass`.
- Applicability: Android 10 (API 29) and later across all ART ABIs.
- Visibility limits: Only the audited public/protected framework methods are checked; hook engines that replace DEX code via `InMemoryDexClassLoader` without setting `kAccNative` on these specific methods are covered by ClassLoader census probes instead.
- Result states: detected (danger when a pure-Java AOSP method reports `Modifier.NATIVE`), clean when all 6 expected framework methods resolve and remain non-native, partial/unavailable (`SUPPORT`) if any required reflective lookup fails on an OEM-customized signature.
- Interpretation: `Modifier.NATIVE` on a pure-Java AOSP lifecycle method is high-confidence evidence of in-process `ArtMethod` flag mutation.

### VM debugger and procfs TracerPid / Seccomp state

- Observable signal: `android.os.Debug.isDebuggerConnected()`, `Debug.waitingForDebugger()`, and `/proc/self/status` `TracerPid` and `Seccomp` fields correlated against `ApplicationInfo.FLAG_DEBUGGABLE`.
- Producing subsystem: ART JDWP / `Dbg::IsDebuggerActive()` (`art/runtime/dbg.cc`), `frameworks/base/core/java/android/os/Debug.java`, and Linux / Android Common Kernel `fs/proc/array.c` (`task_state`).
- Mechanism: `Debug.isDebuggerConnected()` queries `VMDebug.isDebuggerConnected()` (`art/runtime/native/dalvik_system_VMDebug.cc`), while `/proc/self/status` reports the kernel `ptrace` parent PID (`TracerPid`) and seccomp-bpf mode (`Seccomp: 2` set by Zygote for untrusted apps). A non-zero `TracerPid` or connected JDWP session indicates live runtime attachment regardless of `FLAG_DEBUGGABLE`. Waiting for a debugger is not proof of a connected session.
- References: AOSP `frameworks/base/core/java/android/os/Debug.java`, `art/runtime/dbg.cc`, `art/runtime/native/dalvik_system_VMDebug.cc`, `frameworks/base/core/jni/com_android_internal_os_Zygote.cpp` (`set_seccomp_filter`), and `kernel/common` `fs/proc/array.c`.
- Applicability: Android 10 (API 29) and later.
- Visibility limits: `/proc/self/status` reflects the main thread group's `TracerPid`; transient `ptrace` attaches that detach before sampling are not observed here.
- Result states: detected (danger when `TracerPid > 0` or JDWP is connected, regardless of `FLAG_DEBUGGABLE`), review/warning when waiting for JDWP or when `Seccomp=0`, clean when no debugger is observed and TracerPid parses as zero, or partial/unavailable (SUPPORT) when TracerPid cannot be read or parsed.
- Interpretation: Reports actual attachment regardless of debuggable build flags. ART Runtime and Zygisk share the platform JDWP state collector, while the ART Runtime status parser preserves unknown TracerPid/Seccomp values. Seccomp=0 is a policy-context WARNING, not proof of an ART hook or debugger. Per `AGENTS.md` §14, `/proc/self/status` `TracerPid` is derived from the same kernel `ptrace` parent state already sampled by `feature/zygisk` (`thread_probe.cpp`) and `feature/memory` (`runtime_antidebug_monitor.cpp`); here it is collected solely to correlate ART JDWP (`Debug.isDebuggerConnected` / `waitingForDebugger`) and `Seccomp` state against `FLAG_DEBUGGABLE` inside the ART Runtime report, and must not be counted as an independent second `TracerPid` evidence mechanism across detectors.

### Process task comm instrumentation thread census

- Observable signal: Thread names read from `/proc/self/task/<tid>/comm` matching known instrumentation runtime event loops (`gum-js-loop`, `pool-frida`, `frida-gadget`, `linjector`) alongside standard ART daemon threads.
- Producing subsystem: Linux / Android Common Kernel `fs/proc/base.c` (`proc_tid_comm_operations`), Bionic `pthread_setname_np`, and ART `art/runtime/thread_list.cc`.
- Mechanism: Native instrumentation agents spawn dedicated worker and GLib/Gum event-loop threads via `pthread_create` without attaching all of them to the JVM `ThreadGroup`, making them invisible to `Thread.getAllStackTraces()` while still exposing `task_struct->comm` under `/proc/self/task/<tid>/comm`.
- References: `kernel/common` `fs/proc/base.c` (`comm_read`), AOSP `bionic/libc/bionic/pthread_setname_np.cpp`, and `art/runtime/thread_list.cc`; Discovery only: agent thread naming conventions (`gum-js-loop`, `pool-frida`, `frida-gadget`, `linjector`) from Frida Gum / Gadget runtime behavior.
- Applicability: Android 10 (API 29) and later.
- Visibility limits: `/proc/self/task` is readable within the same process, though modified agents may rename worker threads via `prctl(PR_SET_NAME)`. Generic GLib thread names (`gmain`, `gdbus`) alone are treated as review rather than high-confidence danger because legitimate native libraries using GLib can create them.
- Result states: detected (danger on specific instrumentation loop names), review/warning when both `gmain` and `gdbus` co-occur without an explicit Gum loop, clean when every enumerated task `comm` is read cleanly, or partial/unavailable (`SUPPORT`) if `/proc/self/task` cannot be enumerated or any `comm` read fails or returns empty.
- Interpretation: Provides process-wide thread visibility across both ART-attached and native-only threads without claiming thread names alone cannot be spoofed.
