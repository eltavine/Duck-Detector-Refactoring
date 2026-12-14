# Binder timing capability evidence record

Status: reviewed

## Signals

### Original activity Binder transaction timing

- Observable signal: elapsed duration sums for the selected activity Binder target transaction paths against the detector-owned control.
- Producing subsystem: Android Binder dispatch and system_server.
- Mechanism: preserve the original 20 rounds of 100 synchronous calls for each control and each target, exact action and parcel fields, sum ratios and strict boundaries. Current upstream #473 JNI batches, native monotonic deadline, frame-paced rounds and fresh per-invocation samples are preserved. Each feature owns a separate worker and control, with no shared result/cache. Exclusive scan scheduling is shared only to reduce timing interference. Raw per-round durations are retained.
- References: frameworks/base/core/java/android/os/Binder.java; Sui system_server.cpp and LSPosed bridge handlers; NativeTest-publish checker.cpp FindTransactions and InitTransactions (original thresholds).
- Applicability: available activity Binder; handled and unhandled replies both contribute to timing.
- Visibility limits: scheduling, service visibility, partial batches and worker deadline; no partial sample is carried across scans. An in-flight synchronous Binder call is not cancellable. Its worker retains timing admission until actual exit; later timing phases report unavailable rather than overlap.
- Result states: complete ratio, partial, unavailable.
- Interpretation: consumers retain the original heuristic thresholds; the capability does not assign detector verdicts.
