# KernelSU faccessat/fchownat timing comparator

This optional method is **separate** from the existing KernelSU `prctl` timing method in `KERNELSU_TIMING.md`. It reproduces the supplied AArch64 reverse-engineered rank-comparison rule. The original binary's CPU-selection helpers are unavailable, so exact affinity policy is not claimed; the collector prefers the highest advertised frequency among allowed CPUs, and falls back to the caller's allowed CPU set.

## NativeTest-style measurement

- AArch64 only; all other ABIs return `UNSUPPORTED` without sampling.
- On a disposable pthread, bracket the consecutive 10,000-sample loops for raw syscall 48 (`faccessat(-1, nullptr, -1)`) and raw syscall 54 (`fchownat(-1, nullptr, 0, 0, -1)`) with a leading 10,000-sample `fchownat` control loop and `scaling_cur_freq` reads. The invalid parameters are intentional; a successful ownership change is not requested.
- Each sample brackets `CNTVCT_EL0` with `ISB`; counter differences are **ticks**, not nanoseconds. `CNTFRQ_EL0` is reported separately. Raw return codes are counted for diagnostics but do not add eligibility requirements to the original comparator.
- Sort each 64-bit unsigned distribution independently. Count the positions where `sorted_access[i] > sorted_chown[i] + uint64_t(1)`, retaining the exact unsigned overflow semantics of the given NEON expression.
- To prevent mid-run CPU frequency steps (e.g., `schedutil` DVFS ramps) from producing false positives, discard and retry an attempt (up to 3 attempts) if `scaling_cur_freq` changed between the start and end of the run or if the bidirectional same-syscall control (`fchownat` before vs `fchownat` after) exceeds 1,000 anomalies. If all 3 attempts fail stability checks, report `INCONCLUSIVE` instead of a positive verdict.
- **Positive iff state == MEASURED and count > 7000**, not `>= 7000`. Failure to collect or unstable CPU frequency is not a positive or clean verdict.
- CPU affinity is applied and restored inside the disposable pthread. The application thread's affinity is not altered. Resource allocation failures return `UNAVAILABLE` instead of crashing the app.

For an example of expected kernel-side early rejection, inspect `/mnt/c/los/kernel/xiaomi/msm8996/fs/open.c` at `SYSCALL_DEFINE3(faccessat)` and `SYSCALL_DEFINE5(fchownat)` (checkout `6c508401dae0`). Each validates the invalid mode/flags before performing an actual path operation. That historical kernel is not a claim that every Android version or KernelSU fork follows the same internal path.

## Presentation and verdict

The `prctl` and syscall probes retain distinct observations and detail rows. If **either** completes with its original positive pattern, NativeRoot's card and corresponding timing row become red (`DANGER`). This is an **OR** for anomaly presentation, not an assertion that the KernelSU kernel module has been identified. Inconclusive data from the other method must not erase a confirmed positive. The original direct KSU detection flags and root-family strings are not synthesized from timing alone.

## Validation

`python3 feature/nativeroot/data/src/test/native/test_ksu_syscall_timing_compare.py` builds the production comparator on the host and exercises independent sorting, the strict 7000/7001 boundary, the +1 tick comparison, and uint64 overflow semantics. Kotlin tests separately verify payload parsing, unsupported/failed state, per-method UI, and positive OR aggregation. Hardware tests must distinguish measured negative from unsupported, unavailable, or incomplete `prctl` runs.
