<p align="center">
  <img src="app/src/main/ic_launcher-playstore.png" alt="DuckDetector logo" width="128">
</p>

<h1 align="center">DuckDetector</h1>

<p align="center"><strong>On-device Android environment integrity diagnostics backed by Kotlin and native probes.</strong></p>

<p align="center">
  <strong>
    <a href="https://github.com/eltavine/Duck-Detector-Refactoring/releases">Download Nightly</a> ·
    <a href="#quick-start">Documentation</a> ·
    <a href="docs/guides/sdk-integration.md">SDK Integration</a>
  </strong>
</p>

<p align="center">
  <a href="https://github.com/eltavine/Duck-Detector-Refactoring/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/eltavine/Duck-Detector-Refactoring/build.yml?branch=main&amp;style=flat-square&amp;label=build&amp;logo=githubactions&amp;logoColor=white" alt="Main branch build workflow status"></a>
  <a href="#compatibility"><img src="https://img.shields.io/badge/Android-10%2B-3DDC84?style=flat-square&amp;logo=android&amp;logoColor=white" alt="Android 10 or later"></a>
  <a href="https://github.com/eltavine/Duck-Detector-Refactoring/blob/main/LICENSE"><img src="https://img.shields.io/github/license/eltavine/Duck-Detector-Refactoring?style=flat-square" alt="License"></a>
  <a href="https://t.me/duck_detector"><img src="https://img.shields.io/badge/Telegram-Channel-2CA5E0?logo=telegram&logoColor=white&style=flat-square" alt="Telegram channel"></a>
</p>

<p align="center">
  <a href="https://trendshift.io/repositories/44818?utm_source=repository-badge&amp;utm_medium=badge&amp;utm_campaign=badge-repository-44818" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/repositories/44818" alt="eltavine/Duck-Detector-Refactoring | Trendshift" width="250" height="55"></a>
  <a href="https://trendshift.io/repositories/44818?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-44818" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/trendshift/repositories/44818/daily?language=Kotlin" alt="eltavine/Duck-Detector-Refactoring | Trendshift daily Kotlin ranking" width="250" height="55"></a>
</p>

<p align="center">
  <a href="README.md">English</a> &nbsp; <a href="README_ZH.md">简体中文</a>
</p>

> [!IMPORTANT]
> **Why Duck Detector?**
>
> Duck Detector is an Android device environment inspection tool similar to Momo.
>
> While obsessing over whether a device environment is "normal" can be excessive, some apps and services do treat users differently based on device integrity, the system environment, and other risk signals.
>
> This may involve additional identity verification, feature restrictions, denial of service, or opaque risk controls. You might not receive a clear notification or know why your device is being treated differently.
>
> **Duck Detector aims to make these otherwise opaque device-environment signals visible.** We provide diagnostic findings and supporting evidence rather than deciding on behalf of third-party apps whether your device should be trusted.

# Overview

DuckDetector collects and correlates security-relevant evidence on an Android device. It looks for boot-state changes, root and SU artifacts, runtime injection or hooking, mount namespace anomalies, modified system properties, suspicious applications, KeyStore and attestation inconsistencies, and signs of virtualization.

The app combines a Jetpack Compose interface, feature-oriented Gradle modules, and a native C++/assembly library. The same detectors are also published as a UI-free SDK AAR that other applications can embed. Results are diagnostic signals, not an authoritative statement that a device is secure or compromised.

# Quick start

1. **Download** the APK from the [Nightly release](https://github.com/eltavine/Duck-Detector-Refactoring/releases). Each Nightly from `main` has its own `nightly-yyyy-MM-dd-gitshortHash` archive tag. The fixed `update` release contains only `update.json`, which points to the latest immutable archive. Older app versions using the removed `nightly` entry require a manual upgrade. Builds are also posted to the [Telegram channel](https://t.me/duck_detector); there is no stable release yet.
2. **Install** it on a device running Android 10 or later. Root access is not required.
3. **Scan.** The first launch asks you to accept the user agreement and to settle a few startup choices: notifications, Live Update, the online revocation refresh used by the TEE check, and package visibility. Scanning then starts by itself, and each card fills in when its detector finishes.
4. **Read the results** as described below. To report a result or ask for help, [open an issue](https://github.com/eltavine/Duck-Detector-Refactoring/issues) and attach the file saved by **Export Report** at the top of the dashboard; a screenshot of the summary alone is not enough.

## Reading the results

Each card shows one of these statuses:

| Status | Meaning |
| :--- | :--- |
| **Danger**, **Warning** | The detector observed evidence; the card lists what it saw. |
| **All Clear** | The probes ran and found none of the evidence they look for. This does not prove that the device is unmodified. |
| **Info** (Support) | A probe was unsupported or unavailable on this device, so the absence of findings says nothing. |
| **Info** (Error) | The check failed; the card says why. |

To see what a detector looks for and why that counts as evidence, open its evidence record from [Detector coverage](#detector-coverage).

# Detector coverage

System Properties independently maps readable property areas and compares stable values with libc, including the attestation manufacturer properties. Differences are reported with both values; no completed comparisons means reduced coverage. See the [mapped property evidence](./feature/systemproperties/EVIDENCE.md#mapped-property-values-versus-libc) for compatibility and visibility limits.

System Properties also checks property-backed Build and Build.VERSION fields against native libc and independently mapped values. This covers device identity, build/version/security patch, ABI, build flags and all five attestation identity fields, with each field's framework conversion applied. Unsupported fields are skipped and unavailable sources leave coverage incomplete. System appcompat overrides keep the Build comparison incomplete because zygote reloads fields with different rules; native comparisons continue. See the [Build consistency evidence](./feature/systemproperties/EVIDENCE.md#build-libc-and-mapped-property-consistency). The TEE RKP check retains its certificate-related comparisons.

Current feature areas, each linked to its evidence record, which explains what the detector looks for, why that counts as evidence, and what it cannot see:

[`ADB Runtime`](./feature/adbruntime/EVIDENCE.md) · [`ART Runtime`](./feature/artruntime/EVIDENCE.md) · [`Bootloader`](./feature/bootloader/EVIDENCE.md) · [`Custom ROM`](./feature/customrom/EVIDENCE.md) · [`Dangerous Apps`](./feature/dangerousapps/EVIDENCE.md) · [`Heap Residue`](./feature/heapresidue/EVIDENCE.md) · [`Kernel Check`](./feature/kernelcheck/EVIDENCE.md) · [`Location Risk`](./feature/locationrisk/EVIDENCE.md) · [`LSPosed`](./feature/lsposed/EVIDENCE.md) · [`Memory`](./feature/memory/EVIDENCE.md) · [`Mount`](./feature/mount/EVIDENCE.md) · [`Native Root`](./feature/nativeroot/EVIDENCE.md) · [`Network Risk`](./feature/networkrisk/EVIDENCE.md) · [`Play Integrity Fix`](./feature/playintegrityfix/EVIDENCE.md) · [`Root Managers`](./feature/rootmanagers/EVIDENCE.md) · [`SELinux`](./feature/selinux/EVIDENCE.md) · [`SU`](./feature/su/EVIDENCE.md) · [`Sui`](./feature/sui/EVIDENCE.md) · [`System Properties`](./feature/systemproperties/EVIDENCE.md) · [`TEE`](./feature/tee/EVIDENCE.md) · [`Virtualization`](./feature/virtualization/EVIDENCE.md) · [`Zygisk`](./feature/zygisk/EVIDENCE.md)

Dangerous Apps also compares controlled broadcast/package-query behavior, kernel UID task visibility and seccomp user-notification interference with getpriority queries, based on the report supplied by frknkrc44. Exception and callback-semantic mismatches are supporting warnings. Repeated callback timeouts require interleaved caller controls and remain lower-confidence timing evidence; limited visibility and incomplete scans retain explicit coverage states. See the [HMA behavior evidence](./feature/dangerousapps/EVIDENCE.md#hma-behavior-checks) for version limits and attribution.

Android 15–17 additionally compare non-instant UID permissions with fresh package associations. A repeated discrepancy with passing controls produces a warning. It does not identify a hiding module and does not require the target process to run. UID association rechecks bypass Java client caches.

On supported Oplus builds, Dangerous Apps compares `Settings.Secure.debug_package` with PackageManager. A monitored name or a visibility difference is a clue for review. It does not establish installation or concealment. See the [scope and verification notes](./feature/dangerousapps/EVIDENCE.md#oplus-debug-package-records).

The SELinux area also retains an app-zygote SID-table query/registration experiment. Repeated discrepancies are supporting warnings; synchronized policy hiding can leave no discrepancy. Controlled privileged-context writes run in a disposable child with malformed/stock controls; recognition and ordinary-app timing are supporting warnings, an app-zygote AVC lookup-count profile is informational only, and negative observations cannot exclude hidden policy. Access failures and incomplete experiments remain explicit coverage states. See the [SELinux evidence record](./feature/selinux/EVIDENCE.md) for source references and device-validation limits.

`Play Integrity Fix` refers to local indicators associated with integrity-spoofing modifications; DuckDetector does not return an official Google Play Integrity API verdict. The TEE area evaluates Android KeyStore and attestation evidence, including certificate chains, security levels, revocation data, and selected KeyMint, StrongBox, and Soter behavior where supported. RKP build metadata is displayed as informational certificate metadata; its approval values do not determine CTS status, including on RKP V3.

On Android 12 and later, the [TEE operation check](./feature/tee/EVIDENCE.md#operation-error-path) records acceptance of additional authenticated data (AAD) during signing as a device implementation detail. It does not affect the tamper score. The check separately flags AES-GCM operations that accept AAD after plaintext or accept an abort after rejecting late AAD with `INVALID_TAG`.

If an authenticated RKP certificate includes [Verified Boot state](./feature/tee/EVIDENCE.md#rkp-verified-boot) in provisioning key 8, TEE warns when the value differs from `green`. This state was recorded at provisioning and may differ from the current boot state.

Zygisk also shows [init and zygote ptrace I/O checks](feature/zygisk/SYSTEM_PTRACE_IO.md) in its existing Methods section. A calibrated traced-thread fit turns the process row and card red; unavailable, unstable or ambiguous results remain informational. It uses a plain isolated service on Android 10+ without reading logcat and checks the zygote that parents the app, not both ABI zygotes.

Zygisk also checks early ARM64 Android 13–15 stack save areas for JNI-like SIMD residue. A match is a warning, not proof of root; missing locators remain inconclusive. See the [signal and limitations](feature/zygisk/EVIDENCE.md#initial-stack-simd-signature-residue).
LSPosed's existing **Zygote permissions** method also checks readproc (GID 3009) in a plain isolated helper. Confirmed absence is a yellow warning; a failed group check stays informational. The Zygisk I/O service keeps its own readproc precondition without adding another group warning.

Zygisk checks [how startup writes change with isolated process names](feature/zygisk/EVIDENCE.md#provider-startup-io) and compares both roles with measured controls. Bridge and policy settings can suggest Magisk built-in, Zygisk Next, ReZygisk or NeoZygisk after a runtime match. LSPosed uses [the same three pairs](feature/lsposed/EVIDENCE.md#cold-start-io-comparison) to estimate ordinary startup writes. Both comparisons are calibrated on one Android 15 emulator image and can only request review.

Native Root also offers an optional [fsnotify SRCU timing experiment](feature/nativeroot/SRCU_TIMING.md), disabled by default. It requires an explicit choice, uses a temporary private dynamic permission on supported Android 12–14 systems, and reports repeatable contention as supporting evidence. Its thresholds await device calibration; it does not identify KernelSU, and its private-process deadline cannot recover a blocked kernel.

On arm64, Native Root also collects an experimental [init.rc hook timing contrast](feature/nativeroot/INIT_RC_TIMING.md) using private same-metadata files and a dedicated worker. Results remain supporting evidence, preserve failures and raw samples, and do not identify or exclude KernelSU; physical-device calibration is outstanding.

Native Root also collects supporting [KernelSU prctl timing evidence](feature/nativeroot/KERNELSU_TIMING.md) on eligible arm64 processes. Each CPU has an independent preflight; syscall outcomes, retries, histogram support and CPU eligibility remain visible. A complete non-match requires every present CPU; excluded or changing CPUs leave coverage partial. Timing cannot confirm or exclude KernelSU or root.

Supporting modules provide the dashboard, device information, settings, update checks, notifications, license information, and common UI infrastructure.

# How it works

- **Feature modules:** each detector owns its collection, judgement rules, report projection, and UI in its own Gradle modules, while collection code that several detectors share lives in capability modules.
- **Early native capture:** a transparent `NativeActivity` runs before `MainActivity` and records early mount and virtualization evidence.
- **Native probes:** the shared native library performs checks that require direct system calls, `/proc` inspection, timing measurements, linker/runtime visibility, or architecture-specific assembly.
- **Process separation:** selected Zygisk, Mount, Native Root, virtualization, SELinux, LSPosed, and TEE checks run in dedicated or isolated services so evidence can be compared across process boundaries.
- **Exit-handler evidence:** Zygisk checks libc callback mappings and ordered cleared-handler runs from the ordinary app process, with explicit coverage limits and heuristic findings rather than framework identification.
- **Evidence correlation:** the dashboard reports individual findings and coverage states instead of treating one heuristic as conclusive.

# Compatibility

| Area | Details |
| :--- | :--- |
| **Android** | Android 10 or later (`minSdk 29`); compiled and targeted against Android API 37. |
| **ABIs** | Native syscall paths are provided for `arm64-v8a`, `armeabi-v7a`, `x86`, and `x86_64`. Some timing and virtualization trap probes are available only on `arm64-v8a`. |
| **Privileges** | Root access is not required. Android permissions and platform visibility rules still limit what the app can observe. |
| **Device variance** | OEM changes, kernel configuration, Android version, and sandbox policy may cause a probe to be unsupported, unavailable, or lower-confidence. |
| **Network use** | Core device scans run locally. TEE revocation checks always include the bundled snapshot; downloading Google's current revocation feed requires user consent. The app also checks GitHub for Nightly updates after a cold start and when requested from Settings. With GitHub acceleration on, which Chinese-language users are asked about and Settings can switch, those checks and the Nightly download go through the third-party [gh-proxy.com](https://gh-proxy.com/docs) service instead. |

# Architecture

```text
Duck-Detector-Refactoring/
├─ app/                   # UI composition root: activities, dashboard cards, notifications
├─ sdk/runtime/           # Headless composition root: detector catalog, scan API, process hooks, native library registry
├─ sdk/aar/               # The distributable SDK: every headless module fused into one AAR
├─ core/                  # Contracts and shared infrastructure: evidence, native payloads, platform access, reports, scan lifecycle, detector, UI
├─ capability/            # Evidence collection shared by several detectors
├─ feature/               # One detector or supporting feature per directory, split into layers
├─ samples/sdk-consumer/  # A separate application built from the published AAR alone
├─ build-logic/           # Convention plugins, module boundary and dependency validation, generated assets
├─ uihelper/              # Pinned Git submodule: MIUIX / Material UI, included as a separate Gradle build
├─ docs/                  # Architecture overview, guides, and follow-ups
├─ .github/policies/      # Module, native, detector touch point, reflection, and text protocol policies
├─ .github/scripts/       # Repository guards and their self-tests
├─ gradle/                # Version catalog and Gradle wrapper files
├─ scripts/               # Detector scaffold and repository maintenance scripts
├─ build.gradle.kts
└─ settings.gradle.kts
```

Each detector is a set of Gradle modules under `feature/<name>/`:

- `domain`: result models, report models, status definitions, and judgement rules (pure JVM)
- `data`: probes, parsers, repositories, JNI bridges, and Android service access
- `presentation`: the card model, its mapping from the domain report, and the report projection (pure JVM)
- `detector`: the one headless `<Name>Detector` object that binds the other layers for the SDK and the app
- `ui`: the Compose card, the prompts for the detector's consents, and its integration with the dashboard

Dependencies point from `:app` to the SDK, from both to features, from features to capabilities, and from capabilities to core; features never depend on each other. Every module declares exactly the dependencies it uses. The build and CI enforce these rules. See the [architecture overview](./docs/architecture/README.md).

A new detector touches only its own directory and its one line in `DetectorCatalog`, plus one registry line and one policy entry when it has a native unit; the app generates its dashboard cards from the ui modules. One command creates all of it, in a state that builds and reports "Not evaluated" until its probe is written:

```bash
python3 scripts/new_detector.py <name> --description "what it looks for and why that is evidence"
```

Continue with [Adding a detector](./docs/guides/adding-a-detector.md). To run the detectors inside another application, see [Using the SDK](./docs/guides/sdk-integration.md).

Native sources are organized into units. Each unit lives in `src/main/cpp/<unit>/` of the module that owns it, is compiled as its own object library and is linked into `libduckdetector.so`; Kotlin code reaches native results through the JNI bridges of that same module.

# Build

## Requirements

- Android Studio with Android SDK Platform 37 and Build Tools 37.0.0
- JDK 17
- Android NDK 30.0.16138531
- CMake 4.1.2

Dependency and tool versions are defined in [`gradle.properties`](./gradle.properties) and [`gradle/libs.versions.toml`](./gradle/libs.versions.toml).

Initialize the UI submodule after cloning (or clone with `--recurse-submodules`). It is an
independent Gradle build; the detector SDK never depends on it:

```bash
git submodule update --init --recursive
```

## Commands

```bash
# macOS / Linux
./gradlew :app:assembleDebug

# Windows
gradlew.bat :app:assembleDebug
```

For the standard local validation path:

```bash
./gradlew unitTest :app:assembleDebug :app:lintDebug buildHealth
for s in .github/scripts/check-*.py; do python3 "$s"; done
```

The same build also produces the headless SDK as one AAR, without any UI, published to `sdk/aar/build/repository` (see [Using the SDK](./docs/guides/sdk-integration.md)):

```bash
./gradlew :sdk:aar:publish
```

The [Nightly release](https://github.com/eltavine/Duck-Detector-Refactoring/releases) includes the SDK AAR alongside the APK.

Before contributing, read [`CONTRIBUTING.md`](./CONTRIBUTING.md) and [`CODING_STANDARDS.md`](./CODING_STANDARDS.md).

## Release signing

The build uses the `ciRelease` signing configuration only when all four variables are set:

- `ANDROID_KEYSTORE_PATH`
- `ANDROID_KEYSTORE_PASSWORD`
- `ANDROID_KEY_ALIAS`
- `ANDROID_KEY_PASSWORD`

Without the complete set, the local `release` build is signed with the debug key. Do not treat such an artifact as an official release.

Forks run the secret-free **CI** workflow (tests, native compilation and lint) on pushes to `main`; automatic Telegram publication is opt-in. To enable it, add the repository Actions variable `ENABLE_TELEGRAM_RELEASE=true` under **Settings → Secrets and variables → Actions → Variables**, then configure the `Telegram` environment with all six secrets: `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`, `TELEGRAM_BOT_TOKEN`, and `TELEGRAM_CHAT_ID`. Manually dispatched and version-tag release jobs continue to fail when signing credentials are missing; a debug-signed APK is never silently published as a release.

# Privacy and limitations

- Detection is performed on the device. The project does not claim that every modified environment can be detected.
- Network-capable features are limited to the consented TEE revocation refresh, GitHub update metadata and changelog checks (through gh-proxy.com while GitHub acceleration is on), and links explicitly opened by the user.
- Results are heuristic and can contain false positives, false negatives, unsupported checks, or incomplete evidence.
- Hardware-backed KeyStore, StrongBox, Binder behavior, `/proc`, SELinux, mount namespaces, and other low-level interfaces vary by device and OS build.

# Project status

<p align="center">
  <a href="https://www.star-history.com/?repos=eltavine%2FDuck-Detector-Refactoring&type=date&legend=top-left">
   <picture>
     <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=eltavine/Duck-Detector-Refactoring&type=date&theme=dark&legend=top-left&sealed_token=z8Kbufd8a78_gJi-_n_U1dbqg3bT3wexECwhrq7Vx1QpfiXBUdPXV5w_rUQSnu86aVeWxIJJENg8tVTng5ul8xki40oK_UhKF3-_gZgvrhWzbtd7OKm9kg" />
     <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=eltavine/Duck-Detector-Refactoring&type=date&legend=top-left&sealed_token=z8Kbufd8a78_gJi-_n_U1dbqg3bT3wexECwhrq7Vx1QpfiXBUdPXV5w_rUQSnu86aVeWxIJJENg8tVTng5ul8xki40oK_UhKF3-_gZgvrhWzbtd7OKm9kg" />
     <img alt="Star history chart" src="https://api.star-history.com/chart?repos=eltavine/Duck-Detector-Refactoring&type=date&legend=top-left&sealed_token=z8Kbufd8a78_gJi-_n_U1dbqg3bT3wexECwhrq7Vx1QpfiXBUdPXV5w_rUQSnu86aVeWxIJJENg8tVTng5ul8xki40oK_UhKF3-_gZgvrhWzbtd7OKm9kg" />
   </picture>
  </a>
</p>

# Disclaimer

This software is provided "as is", without warranty of any kind. It is intended for education, diagnostics, and security research. The developers are not liable for damage, data loss, or system instability resulting from its use. Interpret heuristic findings in the context of the device, OS build, and available probe coverage.

# License

DuckDetector is licensed under the [Apache License 2.0](./LICENSE).
