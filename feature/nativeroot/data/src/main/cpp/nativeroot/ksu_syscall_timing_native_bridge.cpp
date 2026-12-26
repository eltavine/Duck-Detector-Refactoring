/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email
 * Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "probes/ksu_syscall_timing_compare.h"
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <jni.h>
#include <memory>
#include <new>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>

namespace {
constexpr jlong kProtocol = 2;
constexpr jlong kUnsupported = 1;

#if defined(__aarch64__)
constexpr jlong kMeasured = 0;
constexpr jlong kUnavailable = 2;
constexpr jlong kInconclusive = 3;
struct TimingWorker {
  int cpu = -1;
  bool bound = false;
  bool restored = true;
  uint64_t frequency = 0;
  uint32_t anomalies = 0;
  uint32_t accessInvalid = 0;
  uint32_t chownInvalid = 0;
  uint32_t controlAnomalies = 0;
  uint32_t attempts = 0;
  bool frequencyStepped = false;
  jlong status = kUnavailable;
};

// Raw ARM64 syscall ABI. Invalid path and flags ensure these probes do not
// intentionally access or change an actual filesystem object. They still
// enter syscall dispatch and any kernel hooks installed there.
__attribute__((noinline)) long timed_syscall(uint64_t number, uint64_t a0,
                                             uint64_t a1, uint64_t a2,
                                             uint64_t a3, uint64_t a4,
                                             uint64_t &ticks) {
  uint64_t begin, end;
  asm volatile("isb\n\tmrs %0, cntvct_el0\n\tisb" : "=r"(begin)::"memory");
  register uint64_t x0 asm("x0") = a0;
  register uint64_t x1 asm("x1") = a1;
  register uint64_t x2 asm("x2") = a2;
  register uint64_t x3 asm("x3") = a3;
  register uint64_t x4 asm("x4") = a4;
  register uint64_t x8 asm("x8") = number;
  asm volatile("svc #0"
               : "+r"(x0)
               : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
               : "memory", "cc");
  asm volatile("isb\n\tmrs %0, cntvct_el0\n\tisb" : "=r"(end)::"memory");
  ticks = end - begin; // CNTVCT ticks, not nanoseconds.
  return static_cast<long>(x0);
}

uint64_t read_scaling_cur_freq(int cpu) {
  if (cpu < 0)
    return 0;
  char path[128];
  std::snprintf(path, sizeof(path),
                "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq", cpu);
  FILE *stream = std::fopen(path, "r");
  if (!stream)
    return 0;
  unsigned long frequency = 0;
  if (std::fscanf(stream, "%lu", &frequency) != 1)
    frequency = 0;
  std::fclose(stream);
  return static_cast<uint64_t>(frequency);
}

int preferred_cpu(const cpu_set_t &allowed) {
  int best = -1;
  unsigned long best_frequency = 0;
  for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
    if (!CPU_ISSET(cpu, &allowed))
      continue;
    char path[128];
    std::snprintf(path, sizeof(path),
                  "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq",
                  cpu);
    FILE *stream = std::fopen(path, "r");
    unsigned long frequency = 0;
    if (stream) {
      if (std::fscanf(stream, "%lu", &frequency) != 1)
        frequency = 0;
      std::fclose(stream);
    }
    // Prefer the highest-frequency allowed CPU; when unavailable, use
    // the current CPU if allowed rather than inventing a "big core".
    if (frequency > best_frequency) {
      best = cpu;
      best_frequency = frequency;
    }
  }
  if (best >= 0)
    return best;
  const int current = sched_getcpu();
  if (current >= 0 && current < CPU_SETSIZE && CPU_ISSET(current, &allowed)) {
    return current;
  }
  for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
    if (CPU_ISSET(cpu, &allowed))
      return cpu;
  return -1;
}

void *collect(void *argument) {
  auto &result = *static_cast<TimingWorker *>(argument);
  cpu_set_t saved{};
  const bool has_affinity = sched_getaffinity(0, sizeof(saved), &saved) == 0;
  if (has_affinity) {
    result.cpu = preferred_cpu(saved);
    if (result.cpu >= 0) {
      cpu_set_t selected{};
      CPU_ZERO(&selected);
      CPU_SET(result.cpu, &selected);
      result.bound = sched_setaffinity(0, sizeof(selected), &selected) == 0;
    }
  }
  asm volatile("mrs %0, cntfrq_el0" : "=r"(result.frequency));
  using Samples = std::array<uint64_t, nativeroot::kSyscallTimingSamples>;
  auto control_before = std::unique_ptr<Samples>(new (std::nothrow) Samples{});
  auto access = std::unique_ptr<Samples>(new (std::nothrow) Samples{});
  auto chown = std::unique_ptr<Samples>(new (std::nothrow) Samples{});
  if (!control_before || !access || !chown) {
    if (result.bound)
      result.restored = sched_setaffinity(0, sizeof(saved), &saved) == 0;
    return nullptr;
  }

  // Bracket the consecutive faccessat/fchownat loops with a same-syscall
  // fchownat control and scaling_cur_freq reads so a mid-run DVFS step does
  // not masquerade as a KernelSU hook (issue #471).
  for (uint32_t attempt = 1; attempt <= nativeroot::kSyscallTimingMaxAttempts;
       ++attempt) {
    const int sampled_cpu = result.bound ? result.cpu : sched_getcpu();
    const uint64_t freq_before = read_scaling_cur_freq(sampled_cpu);
    uint32_t access_invalid = 0;
    uint32_t chown_invalid = 0;

    for (size_t i = 0; i < nativeroot::kSyscallTimingSamples; ++i) {
      uint64_t ticks;
      (void)timed_syscall(54, static_cast<uint64_t>(-1), 0, 0, 0,
                          static_cast<uint64_t>(-1), ticks);
      (*control_before)[i] = ticks;
    }
    for (size_t i = 0; i < nativeroot::kSyscallTimingSamples; ++i) {
      uint64_t ticks;
      const auto rc = timed_syscall(48, static_cast<uint64_t>(-1), 0,
                                    static_cast<uint64_t>(-1), 0, 0, ticks);
      (*access)[i] = ticks;
      if (rc < 0)
        ++access_invalid;
    }
    for (size_t i = 0; i < nativeroot::kSyscallTimingSamples; ++i) {
      uint64_t ticks;
      const auto rc = timed_syscall(54, static_cast<uint64_t>(-1), 0, 0, 0,
                                    static_cast<uint64_t>(-1), ticks);
      (*chown)[i] = ticks;
      if (rc < 0)
        ++chown_invalid;
    }

    const uint64_t freq_after = read_scaling_cur_freq(sampled_cpu);
    std::sort(control_before->begin(), control_before->end());
    std::sort(access->begin(), access->end());
    std::sort(chown->begin(), chown->end());

    const uint32_t anomalies =
        nativeroot::count_sorted_syscall_timing_anomalies(*access, *chown);
    const uint32_t control_anomalies =
        nativeroot::count_bidirectional_control_anomalies(*control_before,
                                                          *chown);
    const nativeroot::SyscallTimingRunQuality quality{
        freq_before, freq_after, control_anomalies};

    result.anomalies = anomalies;
    result.accessInvalid = access_invalid;
    result.chownInvalid = chown_invalid;
    result.controlAnomalies = control_anomalies;
    result.attempts = attempt;
    result.frequencyStepped =
        nativeroot::syscall_timing_frequency_stepped(freq_before, freq_after);

    if (nativeroot::syscall_timing_run_valid(quality)) {
      result.status = kMeasured;
      break;
    }
    result.status = kInconclusive;
  }

  if (result.bound)
    result.restored = sched_setaffinity(0, sizeof(saved), &saved) == 0;
  // Even after a failed restore this disposable pthread terminates, so no
  // altered affinity persists on the caller's application thread.
  return nullptr;
}
#endif
} // namespace

extern "C" JNIEXPORT jlongArray JNICALL
Java_com_eltavine_duckdetector_features_nativeroot_data_native_KernelSuSyscallTimingNativeBridge_nativeCollect(
    JNIEnv *env, jobject) {
  // Protocol v2: version, state, anomaly count, chosen CPU, affinity bound,
  // affinity restored, CNTFRQ, failed access syscalls, failed chown syscalls,
  // same-syscall control anomalies, attempt count, frequency stepped flag.
  std::array<jlong, 12> raw{kProtocol, kUnsupported, 0, -1, 0, 1,
                            0,         0,            0, 0,  0, 0};
#if defined(__aarch64__)
  auto worker =
      std::unique_ptr<TimingWorker>(new (std::nothrow) TimingWorker{});
  pthread_t thread;
  if (!worker) {
    raw[1] = kUnavailable;
  } else if (pthread_create(&thread, nullptr, collect, worker.get()) != 0) {
    raw[1] = kUnavailable;
  } else if (pthread_join(thread, nullptr) == 0) {
    raw = {kProtocol,
           worker->status,
           worker->anomalies,
           worker->cpu,
           worker->bound ? 1 : 0,
           worker->restored ? 1 : 0,
           static_cast<jlong>(worker->frequency),
           worker->accessInvalid,
           worker->chownInvalid,
           worker->controlAnomalies,
           worker->attempts,
           worker->frequencyStepped ? 1 : 0};
  } else {
    // A failed join cannot prove that the sampler has exited. Detach and
    // retain its heap state rather than give it a dangling stack pointer.
    pthread_detach(thread);
    worker.release();
    raw[1] = kUnavailable;
  }
#endif
  jlongArray result = env->NewLongArray(static_cast<jsize>(raw.size()));
  if (result)
    env->SetLongArrayRegion(result, 0, static_cast<jsize>(raw.size()),
                            raw.data());
  return env->ExceptionCheck() ? nullptr : result;
}
