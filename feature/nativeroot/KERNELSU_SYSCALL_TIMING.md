# KernelSU faccessat/fchownat timing comparator

This optional method is **separate** from the existing KernelSU `prctl` timing method in `KERNELSU_TIMING.md`. It reproduces the supplied AArch64 reverse-engineered rank-comparison rule. The original binary's CPU-selection helpers are unavailable, so exact affinity policy is not claimed; the collector prefers the highest advertised frequency among allowed CPUs, and falls back to the caller's allowed CPU set.

## NativeTest-style measurement

- AArch64 only; all other ABIs return `UNSUPPORTED` without sampling.
- On a disposable pthread, capture 10,000 time differences around raw syscall 48 (`faccessat(-1, nullptr, -1)`) and then 10,000 differences around raw syscall 54 (`fchownat(-1, nullptr, 0, 0, -1)`). The invalid parameters are intentional; a successful ownership change is not requested.
- Each sample brackets `CNTVCT_EL0` with `ISB`; counter differences are **ticks**, not nanoseconds. `CNTFRQ_EL0` is reported separately. Raw return codes are counted for diagnostics but do not add eligibility requirements to the original comparator.
- Sort both 64-bit unsigned distributions independently. Count the positions where `sorted_access[i] > sorted_chown[i] + uint64_t(1)`, retaining the exact unsigned overflow semantics of the given NEON expression.
- **Positive iff count > 7000**, not `>= 7000`. There is no extra majority, cross-round, return-code, or histogram gate. Failure to collect is not a negative verdict.
- CPU affinity is applied and restored inside the disposable pthread. The application thread's affinity is not altered. Resource allocation failures return `UNAVAILABLE` instead of crashing the app.

For an example of expected kernel-side early rejection, inspect `/mnt/c/los/kernel/xiaomi/msm8996/fs/open.c` at `SYSCALL_DEFINE3(faccessat)` and `SYSCALL_DEFINE5(fchownat)` (checkout `6c508401dae0`). Each validates the invalid mode/flags before performing an actual path operation. That historical kernel is not a claim that every Android version or KernelSU fork follows the same internal path.

## Presentation and verdict

The `prctl` and syscall probes retain distinct observations and detail rows. If **either** completes with its original positive pattern, NativeRoot's card and corresponding timing row become red (`DANGER`). This is an **OR** for anomaly presentation, not an assertion that the KernelSU kernel module has been identified. Inconclusive data from the other method must not erase a confirmed positive. The original direct KSU detection flags and root-family strings are not synthesized from timing alone.

## Validation

`python3 feature/nativeroot/data/src/test/native/test_ksu_syscall_timing_compare.py` builds the production comparator on the host and exercises independent sorting, the strict 7000/7001 boundary, the +1 tick comparison, and uint64 overflow semantics. Kotlin tests separately verify payload parsing, unsupported/failed state, per-method UI, and positive OR aggregation. Hardware tests must distinguish measured negative from unsupported, unavailable, or incomplete `prctl` runs.
