# System properties capability evidence record

Status: reviewed

The system properties capability reads Android property-service values through several access paths and snapshots native property areas. A separate process-local JVM reader is shared by System Properties and Network Risk; its namespace is not the Android property service.

## Signals

### Multi-source property reads

- Observable signal: one property's value through android.os.SystemProperties, getprop, System.getProperty and __system_property_get.
- Producing subsystem: Bionic shared property areas written by init for reflection/getprop/libc; a separate process-local java.util.Properties object for System.getProperty.
- Mechanism: Android reflection/getprop/libc paths converge on the property service. JVM values are supplemental and may be absent or independently modified; equality with Android property-service values is not a platform guarantee.
- References: AOSP [frameworks/base SystemProperties](https://android.googlesource.com/platform/frameworks/base/+/android-15.0.0_r1/core/java/android/os/SystemProperties.java), [libcore System.getProperty](https://android.googlesource.com/platform/libcore/+/android-15.0.0_r1/ojluni/src/main/java/java/lang/System.java); bionic libc/include/sys/system_properties.h; system/core init/property_service.cpp; [Android System API](https://developer.android.com/reference/java/lang/System#getProperty(java.lang.String)).
- Applicability: JVM System.getProperty is public API 1; the namespace separation and Android property wrapper were reviewed at android-15.0.0_r1. Hidden/native Android access remains release-sensitive.
- Visibility limits: SELinux restricts Android property-service reads. JVM reads have separate process scope; the shared readJvmProperty helper preserves success-null versus failure and does not cache. The older multi-source consumer retains its existing empty fallback.
- Result states: consistent, mismatch, unreadable.
- Interpretation: Consumers apply scoped rules; JVM disagreement alone cannot establish an Android property hook. The Network Risk consumer compares only the AOSP-synchronized HTTP proxy endpoint and treats differences as inconclusive INFO.

### Selected Build fields

- Observable signal: current values of selected static fields in `Build` and `Build.VERSION`, including hidden attestation fields.
- Producing subsystem: Android framework initialization of the two classes.
- Mechanism: `readBuildFields` enumerates static fields through HiddenApiBypass and reads only requested names, without process-wide hidden API exemptions. Missing map entries mean absent fields after successful enumeration. Enumeration or field-read failures remain failed results. Scalar values preserve their text, arrays preserve element order, and string sets are sorted. The `readBuildManufacturerForAttestation` wrapper preserves the existing TEE contract of success-null for an absent field.
- References: AOSP [Android 17 Build fields, lines 66-361](https://android.googlesource.com/platform/frameworks/base/+/android-17.0.0_r1/core/java/android/os/Build.java#66), [VERSION fields, lines 372-583](https://android.googlesource.com/platform/frameworks/base/+/android-17.0.0_r1/core/java/android/os/Build.java#372), [attestation selection, lines 1976-1980](https://android.googlesource.com/platform/frameworks/base/+/android-17.0.0_r1/core/java/android/os/Build.java#1976), and [Android 14 r1 selection, lines 1554-1558](https://android.googlesource.com/platform/frameworks/base/+/android-14.0.0_r1/core/java/android/os/Build.java#1554).
- Applicability: field availability differs by release and OEM. Enumeration records actual presence rather than assuming all catalog fields exist. System Properties owns property mappings and version-sensitive conversions; TEE consumes only the attestation manufacturer wrapper.
- Visibility limits: these fields are cached Java state and can change independently of native properties. Read failures are not silently replaced by another field. The reader neither selects property fallbacks nor assigns a verdict.
- Result states: field value, absent field, failed lookup or unsupported value type.
- Interpretation: consumers own consistency rules; readable Build fields are not trusted factory identity.

### Raw boot parameters and property areas

- Observable signal: androidboot.* values in /proc/cmdline and /proc/bootconfig, read-only property handles, and holes in /dev/__properties__.
- Producing subsystem: the bootloader's command line and bionic's property areas.
- Mechanism: init imports androidboot.* as ro.boot.*, so the raw and runtime values agree unless something rewrote one of them.
- References: system/core init/property_service.cpp (ProcessKernelCmdline and ProcessBootconfig); bionic libc/include/sys/system_properties.h. Discovery only for the property area hole heuristics.
- Applicability: bootconfig on Android 12 and later kernels.
- Visibility limits: /proc/cmdline and bootconfig are often unreadable for apps.
- Result states: read, unreadable.
- Interpretation: consumers compare the raw values with the runtime ones.

### Independently mapped property values

- Observable signal: a requested property's value in a fresh read-only mapping of its property-area file, paired with two libc callback reads of the same property.
- Producing subsystem: init writes the property files and bionic maps them into each process. Android appcompat can change the process-visible files or the property name selected by libc.
- Mechanism: map `property_info` and parse its context-name table, then map readable context files and independently walk their property tries. This avoids directory listing, which ordinary apps cannot perform on the 0711 property directory. Read the mapped value before and after the two libc reads; retain only unchanged serials, unchanged mapped values and equal libc results. Preserve empty strings, full long values and whitespace. Emit the actual selected name separately when appcompat selects an override.
- References: AOSP bionic [context enumeration, android-17.0.0_r1, lines 45-64](https://android.googlesource.com/platform/bionic/+/android-17.0.0_r1/libc/system_properties/contexts_serialized.cpp#45) and [0711 directory, line 109](https://android.googlesource.com/platform/bionic/+/android-17.0.0_r1/libc/system_properties/contexts_serialized.cpp#109); system/core [property-info header and context lookup, lines 61-68 and 154-171](https://android.googlesource.com/platform/system/core/+/android-17.0.0_r1/property_service/libpropertyinfoparser/include/property_info_parser/property_info_parser.h#61); bionic [trie ordering, line 220](https://android.googlesource.com/platform/bionic/+/android-17.0.0_r1/libc/system_properties/prop_area.cpp#220) and [stable mutable reads, lines 209-224](https://android.googlesource.com/platform/bionic/+/android-17.0.0_r1/libc/system_properties/system_properties.cpp#209).
- Applicability: source layouts were checked at Android 10, 11, 12, 12L, 13, 14, 15, 16 and 17 release tags. The reader uses the file size rather than assuming a page size or a 128 KiB area. Android 15/16 appcompat bind-mounts its files at the ordinary property path; short `ro.*` values use bounded NUL termination because override writes can retain the old serial length. Android 17 uses `BIONIC_APPCOMPAT_OVERRIDE` to select `ro.appcompat_override.<name>` before the original name. See [Android 16 Zygote, line 1820](https://android.googlesource.com/platform/frameworks/base/+/android-16.0.0_r1/core/jni/com_android_internal_os_Zygote.cpp#1820), [Android 16 callback, line 238](https://android.googlesource.com/platform/bionic/+/android-16.0.0_r1/libc/system_properties/system_properties.cpp#238), [override write, line 397](https://android.googlesource.com/platform/bionic/+/android-16.0.0_r1/libc/system_properties/system_properties.cpp#397), and [Android 17 override enablement and lookup, lines 145-189](https://android.googlesource.com/platform/bionic/+/android-17.0.0_r1/libc/system_properties/system_properties.cpp#145). These are source checks, not device validation.
- Visibility limits: denied or invalid areas, absent or ambiguous mapped names, dirty values and changing samples are skipped. A mapped-present/libc-missing result is retained only when both libc lookups report absence. Missing mapped evidence is not a mismatch. The mapping observes this process's filesystem namespace; it is not a hardware-backed or trusted external reference. Changes applied equally to the files and libc, or interception of the mapping path itself, can remain invisible.
- Result states: completed value pairs, including explicit libc absence; mapped context count; no completed comparisons. Older payloads have no completed comparisons. Escaped tab-separated payload fields preserve delimiters and distinguish an empty value from a missing record.
- Interpretation: the capability reports observations without assigning severity. Consumers must not treat a zero-comparison snapshot as a clean comparison.

### Property-area hole scan compatibility

- Observable signal: unoccupied ranges below a property area's allocation cursor after marking reachable trie nodes, property records and long values.
- Producing subsystem: bionic's append-only property-area allocator.
- Mechanism: enumerate context names through `property_info` as above. Walk live objects first, then reserve the 92-byte dirty backup block only if the requested range fits and no live object occupies it. This lets the system-properties scan accept Android 10 areas without imposing Android 11's minimum allocation size. The custom-ROM consumer still controls whether backup marking is enabled.
- References: AOSP bionic [Android 10 root allocation, prop_area.h line 108](https://android.googlesource.com/platform/bionic/+/android-10.0.0_r1/libc/system_properties/include/system_properties/prop_area.h#108) and [Android 11 dirty backup allocation, line 122](https://android.googlesource.com/platform/bionic/+/android-11.0.0_r1/libc/system_properties/include/system_properties/prop_area.h#122).
- Applicability: the allocator layouts were checked in Android 10-17 sources; device checks are still pending.
- Visibility limits: only readable and parseable areas are scanned. The unused-range rule does not prove that a backup block exists; a fully unoccupied first 92-byte range on a modified Android 10 area can still be masked. Hole interpretation remains a heuristic.
- Result states: holes found, no holes observed, unavailable.
- Interpretation: no new hole severity is introduced. This changes discovery and layout handling while preserving the existing feature rules.
