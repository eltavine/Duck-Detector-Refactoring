# Sui evidence record

Status: reviewed

Sui reports observable endpoints, deployment artifacts and timing anomalies, not root authorization. Absence of evidence does not exclude a hidden or unsupported runtime.

## Signals

### Direct Binder
- Observable signal: non-null service Binder returned to an ordinary or isolated app.
- Producing subsystem: Binder dispatch and Sui SystemServer bridge.
- Mechanism: independent request in each process scope; descriptor is corroborating evidence, not a prerequisite for the original non-null predicate.
- References: frameworks/base/core/java/android/os/Binder.java; Sui module/src/main/cpp/core/system_server.cpp and BridgeService.java.
- Applicability: reachable activity Binder; Sui versions with isolated UID filtering reject isolated requests.
- Visibility limits: UID filtering, Hide, service availability and compatible implementations.
- Result states: detected, not observed, unavailable.
- Interpretation: endpoint evidence; no privileged service operation is invoked.

### Legacy broadcast
- Observable signal: system-UID callback with the expected service descriptor.
- Producing subsystem: ActivityManager broadcast dispatch and Sui compatibility handler.
- Mechanism: ordinary and isolated observations use independent Framework and verified raw carriers, subject to target-package absence and layout checks.
- References: frameworks/base/core/java/android/app/ContextImpl.java and IActivityManager.aidl; Sui LegacyShizukuBinderCompat.java, system_server.cpp.
- Applicability: optional legacy compatibility; raw carrier requires a verified API 37 layout; fixed Sui versions reject isolated callers.
- Visibility limits: package visibility, callback deadline, Hide and Framework restrictions.
- Result states: detected, not observed, unavailable, unsupported.
- Interpretation: matching callback is endpoint evidence, not service authorization.

### Java mount view
- Observable signal: Sui-specific mount source or target in own mountinfo or mounts.
- Producing subsystem: VFS mount namespaces and Sui deployment.
- Mechanism: match root, mount point and source fields in ordinary and isolated mount records; retain completed positive evidence. Shell directory names under /data/local/tmp are outside the detection scope.
- References: kernel/common/fs/proc_namespace.c; Sui adb_root.hpp.
- Applicability: visible Sui deployment mounts, including optional ADB Root.
- Visibility limits: namespace filtering, truncated records and stale mounts.
- Result states: artifact observed, not observed, unavailable.
- Interpretation: deployment evidence, not proof of a running service.

### Native isolated mount view
- Observable signal: exact Sui mount paths in a verified native isolated UID's mountinfo.
- Producing subsystem: zygote_next and VFS mount namespaces.
- Mechanism: helperprocess returns a dedicated Sui mount snapshot, independent of generic Mount payload validity.
- References: frameworks/base/core/java/android/content/pm/ServiceInfo.java; kernel/common/fs/proc_namespace.c; capability/helperprocess/EVIDENCE.md.
- Applicability: API 37+ native isolated service; exact Sui-specific mount records when present.
- Visibility limits: unsupported platform, UID validation, service failure and mount visibility.
- Result states: artifact observed, not observed, unavailable, unsupported.
- Interpretation: exact paths identify mount residue; generic ADB or Zygisk mounts do not.

### Fixed paths and passive artifacts
- Observable signal: Sui-specific file metadata and exact deployment path tokens in own maps and FD links.
- Producing subsystem: VFS, procfs and Android package visibility.
- Mechanism: native stat/lstat/open checks and exact path-field matches in own-process bounded reads; six fixed-path rules in each process scope. Package presence and SELinux identity are context.
- References: system/core/rootdir/init.usb.rc; system/sepolicy/private/file_contexts, untrusted_app_all.te, isolated_app_all.te; kernel/common/fs/stat.c and fs/proc/base.c.
- Applicability: readable deployment residue, including historical APK/DEX paths.
- Visibility limits: DAC, SELinux, namespace, FD races and read limits; see POLICY_PRUNING.md.
- Result states: artifact observed, context only, not observed, unavailable.
- Interpretation: permission denial or a generic wrapper alone is not positive evidence.

### Binder timing
- Observable signal: Sui elapsed-time sum ratio exceeding 1.7.
- Producing subsystem: Binder and SystemServer dispatch.
- Mechanism: independent native control and target; 20 complete frame-paced rounds of 100 calls per batch, fresh samples, strict threshold. Timing admission is held until actual worker completion.
- References: frameworks/base/core/java/android/os/Binder.java; capability/bindertiming/EVIDENCE.md; NativeTest checker.cpp FindTransactions.
- Applicability: accessible activity Binder and complete sampling.
- Visibility limits: scheduling, timeouts and incomplete samples; timing is heuristic.
- Result states: timing anomaly, not observed, unavailable.
- Interpretation: timing anomaly is independent of endpoint observation.

### Experimental paired Binder kernel timing
- Observable signal: same App-UID ActivityManager `_SUI` transaction compared with two unhandled controls. All payloads are identical; transaction outcomes must remain stable throughout the collection.
- Producing subsystem: Android Binder IPC, ActivityManager running in system_server, and elapsed-time measurements collected from an ordinary application process.
- Mechanism: balanced AB/BA transactions collect 12 blocks of 80 pairs for each target/control-A, target/control-B, and control-A/control-B comparison. Per-order control median/MAD normalizes log1p latencies; signed U-style Gaussian kernel estimates at three bandwidths feed the frozen marginal-family asinh/LogSumExp score. The joint-family score is diagnostic only. The legacy D statistic and fixed D threshold are not used for classification.
- References: frameworks/base/core/java/android/os/Binder.java and frameworks/base/core/java/android/app/IActivityManager.aidl for the Binder transaction interface; feature/sui/data/src/main/kotlin/com/eltavine/duckdetector/features/sui/data/repository/OriginalSuiTimingProbe.kt and feature/sui/domain/src/main/kotlin/com/eltavine/duckdetector/features/sui/domain/SuiTimingKernelStatistics.kt for the sampling and estimator implementation.
- Applicability: the ActivityManager Binder must be accessible, both control transactions must remain unhandled, and sampling must finish without deadline or transaction-outcome errors. An experimental candidate cutoff is applied only when an exact build-matched frozen calibration is available; unmatched builds remain contextual.
- Visibility limits: Binder scheduling, CPU load, thermal and cache effects can affect timings; repeated calls are temporally dependent. U-style diagonal exclusion does not guarantee an unbiased independent-sample estimator, and proxy-control calibration does not establish a population false-positive rate for Sui-absent devices.
- Result states: EXPERIMENTAL_TIMING_ANOMALY (Warning only on a matched calibration and marginal-score exceedance), CONTEXT (below cutoff or unsupported calibration), DIAGNOSTIC_UNAVAILABLE (sampling, control, or deadline failure).
- Interpretation: a score above the calibrated marginal cutoff is an experimental timing anomaly, not direct proof of Sui. A non-hit does not prove Sui absence. The independent NativeTest Sui ratio threshold `R > 1.7` and its Danger mapping remain unchanged.

## Validation expectations

- Direct endpoint, Binder timing, and passive artifacts are independent evidence categories; one category's failure does not erase already completed observations.
- Framework and raw legacy carriers are separately gated by platform compatibility, permissions, and the expected response descriptor.
- A negative observation or timeout is not proof of absence of a hidden runtime. The experimental timing candidate remains Warning-only.
