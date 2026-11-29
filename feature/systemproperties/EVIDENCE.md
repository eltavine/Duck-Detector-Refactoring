# System Properties evidence record

Status: reviewed

The System Properties detector asks whether security-relevant properties describe a debug, unlocked or modified build, and whether property sources disagree in a way that suggests rewriting.

## Signals

### Security property catalog

- Observable signal: build type and tags, debuggable and secure flags, encryption state, OEM unlock state, custom ROM version properties, and Build.TYPE, Build.TAGS and Build.FINGERPRINT against the matching properties.
- Producing subsystem: init's property service and the build's property files.
- Mechanism: user builds set fixed values for these properties; debug builds, unlocked devices and custom ROMs differ.
- References: system/core init/property_service.cpp; frameworks/base services/core/java/com/android/server/pdb/PersistentDataBlockService.java (sets sys.oem_unlock_allowed at android-15.0.0_r1, no longer at android-16.0.0_r1).
- Applicability: AOSP sets sys.oem_unlock_allowed through Android 15, but no longer sets it from Android 16; a later value may come from a vendor or other writer and is not, by itself, proof of tampering.
- Visibility limits: properties whose context apps may not read return empty.
- Result states: danger, warning, info, clean.
- Interpretation: each rule's severity reflects what the value shows; a custom ROM property is a finding about the build. sys.oem_unlock_allowed and ro.oem_unlock_supported are informational (neutral) on all Android versions: permission/support for unlocking is not evidence that the bootloader is unlocked. Actual lock-state properties and independently detected source inconsistencies retain their existing severity.

### Source consistency

- Observable signal: the same property read through android.os.SystemProperties, getprop, System.getProperty and native __system_property_get.
- Producing subsystem: bionic's property area, the framework wrapper, and the getprop tool.
- Mechanism: a module that hooks one read path, or resets a property after boot, leaves sources in disagreement.
- References: bionic libc/include/sys/system_properties.h; frameworks/base core/java/android/os/SystemProperties.java; capability/systemproperties/EVIDENCE.md.
- Applicability: every release.
- Visibility limits: getprop runs with this app's own permissions.
- Result states: mismatch, consistent, unavailable.
- Interpretation: a disagreement is evidence of rewriting.

### Raw boot parameters and property area layout

- Observable signal: androidboot.* in /proc/cmdline and /proc/bootconfig, and holes in the /dev/__properties__ areas.
- Producing subsystem: the bootloader's command line and bionic's property areas.
- Mechanism: init imports androidboot.* as ro.boot.*; resetprop-style tools rewrite property areas and can leave holes.
- References: system/core init/property_service.cpp (bootconfig and cmdline import); bionic libc/include/sys/system_properties.h. Discovery only for the property area hole heuristics.
- Applicability: bootconfig on Android 12 and later kernels.
- Visibility limits: /proc/cmdline and bootconfig are often unreadable for apps.
- Result states: mismatch, hole found, consistent, unavailable.
- Interpretation: holes and raw-versus-runtime mismatches are danger or warning by rule.

### Mapped property values versus libc

- Observable signal: a stable mapped property value differs exactly from two matching libc reads, including a property present in the mapped area but absent from both libc lookups.
- Producing subsystem: bionic's process-local property lookup and the readable property-area files supplied by init.
- Mechanism: consume paired reads from the systemproperties capability. Compare each mapped value only with the paired libc value for the same requested property; do not normalize case or whitespace, and do not replace these samples with an earlier multi-source snapshot. Android appcompat's selected name is retained in the evidence detail.
- References: [capability collection and release-specific bionic sources](../../capability/systemproperties/EVIDENCE.md#independently-mapped-property-values); AOSP frameworks/base [Build.MANUFACTURER_FOR_ATTESTATION, android-17.0.0_r1 lines 128-129](https://android.googlesource.com/platform/frameworks/base/+/android-17.0.0_r1/core/java/android/os/Build.java#128) and [getVendorDeviceIdProperty, lines 1976-1980](https://android.googlesource.com/platform/frameworks/base/+/android-17.0.0_r1/core/java/android/os/Build.java#1976).
- Applicability: uses the security-rule and informational property catalog, including `ro.product.manufacturer_for_attestation` and its `ro.product.vendor.manufacturer` fallback. Each manufacturer property is compared with its own libc value; they need not equal each other or `ro.product.manufacturer`. This checks software property consistency, not the RKP certificate or hardware attestation result. Android 10-17 source compatibility and appcompat handling are recorded by the capability; runtime validation is pending.
- Visibility limits: only completed stable pairs are judged. Unreadable areas, missing mapped properties and changing samples do not become suspicious findings. Matching visible pairs do not exclude spoofing that changes both sources or hides itself from file access.
- Result states: DANGER for any completed mismatch, CLEAN for one or more completed comparisons with no mismatch, SUPPORT/unavailable for zero completed comparisons. The report uses a typed availability field so zero comparisons reduce coverage even when the separate hole scan succeeds.
- Interpretation: a mismatch is evidence that the two property views disagree, not attribution to Device Faker or another specific module. Existing property rules, hole scoring and unscored mtime diagnostics retain their meanings.

### Property area modification times

- Research attribution: [SakanyaNotBot's work](https://github.com/SakanyaNotBot) is credited as the research source for the property-area modification-time observation/method that motivated this diagnostic. The attribution is recorded in [PR #364's clarification](https://github.com/eltavine/Duck-Detector-Refactoring/pull/364#issuecomment-6096044000).
- Implementation contributions: Searchur contributed the DuckDetector implementation in PR #364; eltavine contributed the subsequent platform analysis and correction to keep the observations as unscored diagnostics. Research attribution is distinct from these implementation and analysis contributions; the platform references below establish the recorded mechanism and interpretation.
- Observable signal: the lstat modification times of the debug_prop, radio_prop and system_prop property-area files, recorded as a diagnostic.
- Producing subsystem: init's property service and bionic's property areas on the /dev tmpfs, together with the kernel's write-fault path for shared file mappings.
- Mechanism: init creates one area file per context, maps it MAP_SHARED and writes properties as stores to that mapping, never with write(2). tmpfs has no page_mkwrite, so the kernel updates the file's mtime only when a process takes a write fault on such a mapping, typically its first store to a page not yet mapped in it, or to one whose mapping was torn down since; rewriting an existing property in place usually leaves the mtime alone. The time is the coarse, tick-granular wall clock, which can still read near 1970 early in boot and is stepped later. init creates the files in property_info's sorted context order (debug, radio, system), so creation order alone does not make debug newer than radio.
- References: bionic libc/system_properties/prop_area.cpp (map_prop_area_rw) and contexts_serialized.cpp; system/core property_service/libpropertyinfoserializer/trie_builder.h (contexts kept in a sorted set); kernel/common mm/memory.c (fault_dirty_shared_page), mm/shmem.c (shmem_vm_ops) and fs/inode.c (current_time); frameworks/base services/core/java/com/android/server/SystemClockTime.java (initializeIfRequired, for a boot clock "like 1970-01-01"); system/sepolicy public/property.te and private/property.te (core_property_type), private/domain.te and public/te_macros (get_prop).
- Applicability: API 29 and later. bionic and the policy read the same at android-10.0.0_r1 and AOSP main, and the fault path is the same in ACK deprecated/android-4.19-stable, android11-5.4 and android15-6.6; vendor kernels were not checked.
- Visibility limits: the three types carry core_property_type, which AOSP policy lets appdomain read, getattr included. A vendor policy that denies it, a missing file and a non-regular file are recorded for that file with the errno or reason, and show no time.
- Result states: one informational row under the detection methods with each file's UTC mtime, its lstat errno, or "not a regular file". It never changes the card's status, verdict or review count.
- Interpretation: none. No tool or modification is known to leave a particular order: a normal boot can stamp the radio area before the clock is set while the debug and system areas take later faults, and root can rewrite any of these times with utimensat. The times are kept so that devices can be compared; scoring them needs a mechanism-backed hypothesis and data from stock and modified devices.
