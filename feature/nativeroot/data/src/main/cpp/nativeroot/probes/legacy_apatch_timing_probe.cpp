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

#include "nativeroot/probes/legacy_apatch_timing_probe.h"
#include "common/seccomp_child.h"
#include "nativeroot/common/native_copy.h"
#include "nativeroot/probes/legacy_timing_thresholds.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

namespace duckdetector::nativeroot {
namespace {

constexpr char kMincoreLabel[] = "NativeTest APatch mincore";
constexpr char kTimingLabel[] = "NativeTest APatch timing";
constexpr char kValueUnavailable[] = "Unavailable";
constexpr char kValueMet[] = "Legacy APatch threshold met";
constexpr char kValueBelow[] = "Below threshold";
constexpr char kValueUnsupportedAbi[] = "Unsupported ABI";

// The raw strings remain canonical evidence; the typed copy carries the same meaning as code and
// typed arguments so presentation no longer matches on English sentences.
void append_typed_finding(ProbeResult &result, const char *label, copy::CopyText label_copy,
                          const char *value, copy::CopyText value_copy, std::string detail,
                          copy::CopyText detail_copy, Severity severity) {
  Finding finding;
  finding.group = "SYSCALL";
  finding.label = label;
  finding.value = value;
  finding.detail = detail;
  finding.severity = severity;
  finding.label_copy = label_copy;
  finding.value_copy = value_copy;
  finding.detail_copy = detail_copy;
  result.findings.push_back(finding);
}

#if defined(__aarch64__)
constexpr uint64_t kDoAuth = UINT64_C(0x8000000000001008);
constexpr uint64_t kNoAuth = UINT64_C(0x8000000000000000);
constexpr uint64_t kOriginalSupercall = 45;
constexpr size_t kRounds = 20;
// The original NativeTest buffer is a long unresolvable absolute path.
// Guard against an existing file before invoking the stock truncate syscall.
constexpr const char kMissingOriginalPath[] =
    "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Measurement {
  std::array<uint64_t, kRounds> do_auth{};
  std::array<uint64_t, kRounds> no_auth{};
  int mincore_no = -1; // 0 = absent, 1 = page-in, -1 = unavailable
  int mincore_do = -1;
  bool valid = false;
  int error = 0;
};

uint64_t ten_original_svcs(uint64_t length) {
  uint64_t start = 0, end = 0;
  register uint64_t x0 asm("x0") =
      reinterpret_cast<uintptr_t>(kMissingOriginalPath);
  register uint64_t x1 asm("x1") = length;
  register uint64_t x8 asm("x8") = kOriginalSupercall;
  register uint64_t x9 asm("x9") =
      reinterpret_cast<uintptr_t>(kMissingOriginalPath);
  asm volatile("mrs %0, cntvct_el0\n\t"
               "mov x0, x9\n\tsvc #0\n\t"
               "mov x0, x9\n\tsvc #0\n\t"
               "mov x0, x9\n\tsvc #0\n\t"
               "mov x0, x9\n\tsvc #0\n\t"
               "mov x0, x9\n\tsvc #0\n\t"
               "mov x0, x9\n\tsvc #0\n\t"
               "mov x0, x9\n\tsvc #0\n\t"
               "mov x0, x9\n\tsvc #0\n\t"
               "mov x0, x9\n\tsvc #0\n\t"
               "mov x0, x9\n\tsvc #0\n\t"
               "mrs %1, cntvct_el0\n\t"
               : "=&r"(start), "=&r"(end), "+r"(x0)
               : "r"(x1), "r"(x8), "r"(x9)
               : "memory", "cc");
  return end > start ? end - start : 0;
}

int mincore_branch(uint64_t key) {
  const auto size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
  if (size < 4096 || size > 65536)
    return -1;
  void *address =
      mmap(nullptr, size, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (address == MAP_FAILED)
    return -1;
  unsigned char byte = 0;
  int result = -1;
  if (mincore(address, size, &byte) == 0 && byte == 0) {
    (void)syscall(kOriginalSupercall, address, key);
    byte = 0;
    if (mincore(address, size, &byte) == 0)
      result = byte == 0 ? 0 : 1;
  }
  (void)munmap(address, size);
  return result;
}

Measurement sample(bool mincore_only) {
  Measurement observation{};
  if (mincore_only) {
    observation.mincore_no = mincore_branch(kNoAuth);
    observation.mincore_do = mincore_branch(kDoAuth);
    observation.valid = true;
    return observation;
  }
  struct stat st{};
  if (lstat(kMissingOriginalPath, &st) == 0 || errno != ENOENT) {
    observation.error = EEXIST;
    return observation;
  }
  // Original NativeTest alternates pair order, then independently sorts
  // twenty measured groups. Exactly ten svc calls per group.
  for (size_t i = 0; i < kRounds; ++i) {
    if (i & 1u) {
      observation.do_auth[i] = ten_original_svcs(kDoAuth);
      observation.no_auth[i] = ten_original_svcs(kNoAuth);
    } else {
      observation.no_auth[i] = ten_original_svcs(kNoAuth);
      observation.do_auth[i] = ten_original_svcs(kDoAuth);
    }
    if (!observation.do_auth[i] || !observation.no_auth[i]) {
      observation.error = EIO;
      return observation;
    }
  }
  observation.valid = true;
  return observation;
}

bool in_child(Measurement &observation, int &error, bool mincore_only = false) {
  int pipes[2]{-1, -1};
  if (pipe2(pipes, O_CLOEXEC) != 0) {
    error = errno;
    return false;
  }
  const pid_t pid = fork();
  if (pid == 0) {
    close(pipes[0]);
    if (!common::install_seccomp_trap_exit())
      _exit(3);
    const auto result = sample(mincore_only);
    const bool wrote = write(pipes[1], &result, sizeof(result)) ==
                       static_cast<ssize_t>(sizeof(result));
    close(pipes[1]);
    _exit(wrote ? 0 : 4);
  }
  close(pipes[1]);
  if (pid < 0) {
    error = errno;
    close(pipes[0]);
    return false;
  }
  pollfd pfd{pipes[0], POLLIN, 0};
  int rv;
  do {
    rv = poll(&pfd, 1, 500);
  } while (rv < 0 && errno == EINTR);
  if (rv != 1 || !(pfd.revents & POLLIN)) {
    error = rv == 0 ? ETIMEDOUT : (errno ? errno : EIO);
    (void)kill(pid, SIGKILL);
    close(pipes[0]);
    (void)waitpid(pid, nullptr, 0);
    return false;
  }
  const ssize_t bytes = read(pipes[0], &observation, sizeof(observation));
  close(pipes[0]);
  int status{};
  if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) ||
      WEXITSTATUS(status) != 0 ||
      bytes != static_cast<ssize_t>(sizeof(observation))) {
    error = common::seccomp_trapped(status) ? EPERM : EPROTO;
    return false;
  }
  return true;
}
#endif
} // namespace

ProbeResult run_legacy_apatch_timing_observation() {
  ProbeResult result;
#if defined(__aarch64__)
  // NativeTest FindAPatch independently ORs mincore and timing positives.
  // Separate child lifetimes so even a timing trap cannot discard the first result.
  struct utsname kernel{};
  if (uname(&kernel) != 0) {
    append_typed_finding(
        result, kMincoreLabel, copy::LegacyMincoreLabel(), kValueUnavailable,
        copy::CommonValueUnavailable(), "Cannot establish legacy kernel applicability.",
        copy::LegacyMincoreDetailUnameFailed(), Severity::kInfo);
  } else if (kernel.release[0] >= '0' && kernel.release[0] <= '4') {
    Measurement residency{};
    int residency_error = 0;
    if (!in_child(residency, residency_error, true) ||
        residency.mincore_no < 0 || residency.mincore_do < 0) {
      append_typed_finding(
          result, kMincoreLabel, copy::LegacyMincoreLabel(), kValueUnavailable,
          copy::CommonValueUnavailable(), "Original mincore observation failed (Error 510).",
          copy::LegacyMincoreDetailFailed(), Severity::kInfo);
    } else {
      const bool hit = residency.mincore_no == 0 && residency.mincore_do == 1;
      append_typed_finding(
          result, kMincoreLabel, copy::LegacyMincoreLabel(), hit ? kValueMet : kValueBelow,
          hit ? copy::LegacyValueMet() : copy::TimingValueBelow(),
          "Independent original mincore page-residency differential.",
          copy::LegacyMincoreDetailIndependent(), hit ? Severity::kDanger : Severity::kInfo);
    }
  }
  Measurement measure{};
  int error = 0;
  if (!in_child(measure, error) || !measure.valid) {
    const int failure = error ? error : measure.error;
    append_typed_finding(
        result, kTimingLabel, copy::LegacyTimingLabel(), kValueUnavailable,
        copy::CommonValueUnavailable(),
        "Original 20x10-svc comparison could not finish (errno=" + std::to_string(failure) +
            "); no negative verdict.",
        copy::LegacyTimingDetailUnfinished(failure), Severity::kInfo);
    return result;
  }
  double ratio = 0;
  const auto threshold =
      legacy_timing::apatch_timing(measure.do_auth, measure.no_auth, ratio);
  if (threshold == legacy_timing::Threshold::kUnavailable) {
    append_typed_finding(
        result, kTimingLabel, copy::LegacyTimingLabel(), kValueUnavailable,
        copy::CommonValueUnavailable(),
        "Original 20-pair sorted median ratio was "
        "invalid; not an evaluated negative.",
        copy::LegacyTimingDetailInvalidRatio(), Severity::kInfo);
    return result;
  }
  const bool timing = threshold == legacy_timing::Threshold::kMet;
  char ratio_text[32]{};
  std::snprintf(ratio_text, sizeof(ratio_text), "%.4f", ratio);
  char detail[350]{};
  std::snprintf(
      detail, sizeof(detail),
      "NativeTest ARM64 syscall 45: 20 alternating groups of 10 raw svc; "
      "sorted median ratio=%.4f (original >=2.0). Mincore is reported independently.",
      ratio);
  append_typed_finding(
      result, kTimingLabel, copy::LegacyTimingLabel(), timing ? kValueMet : kValueBelow,
      timing ? copy::LegacyValueMet() : copy::TimingValueBelow(), detail,
      copy::LegacyTimingDetailResult(ratio_text), timing ? Severity::kDanger : Severity::kInfo);
#else
  append_typed_finding(
      result, kTimingLabel, copy::LegacyTimingLabel(), kValueUnsupportedAbi,
      copy::TimingValueUnsupportedAbi(),
      "The original timing syscall workload only applies to AArch64.",
      copy::LegacyTimingDetailArm64Only(), Severity::kInfo);
#endif
  return result;
}
} // namespace duckdetector::nativeroot
