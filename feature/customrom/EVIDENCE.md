# Custom ROM evidence record

Status: reviewed

The Custom ROM detector asks whether this build is a community or modified ROM rather than the vendor's release. A custom ROM is a modification, not by itself root or compromise.

## Signals

### ROM properties and build fields

- Observable signal: ROM-specific properties such as ro.lineage.version, ROM tokens in Build fields, and ROM framework classes reachable by reflection.
- Producing subsystem: init's property service, which loads the build's property files, and the framework's Build class.
- Mechanism: community ROMs set their own version properties and ship their own framework classes.
- References: system/core init/property_service.cpp (build properties become ro.* values). Discovery only for the list of ROM property and class names.
- Applicability: every release.
- Visibility limits: a ROM can omit or rename its markers.
- Result states: detected, clean.
- Interpretation: a ROM marker is a finding about the build, not about root.

### Bootloader lock state

- Observable signal: ro.boot.flash.locked.
- Producing subsystem: the bootloader, through init.
- Mechanism: init copies androidboot.flash.locked from the kernel command line or bootconfig into ro.boot.flash.locked.
- References: system/core init/property_service.cpp (androidboot.* to ro.boot.* import).
- Applicability: bootloaders are not required to pass the value, so it can be empty.
- Visibility limits: an empty or unreadable value says nothing about the lock state.
- Result states: unlocked, not observed.
- Interpretation: only an explicit unlocked value is a finding.

### ROM services, packages and native residue

- Observable signal: ROM-specific system services, installed ROM packages, ROM libraries in /proc/self/maps, ROM files, policy files and native symbols.
- Producing subsystem: ServiceManager, PackageManager, and the filesystem.
- Mechanism: ROMs register their own services and install their own packages and libraries.
- References: frameworks/base core/java/android/content/pm/PackageManager.java (package visibility); kernel/common Documentation/filesystems/proc.rst (maps). Discovery only for the service, package and file catalogs.
- Applicability: every release; Pixel-only service checks run only on Pixel builds.
- Visibility limits: ServiceManager lookups can fail and package visibility can be restricted; both reduce coverage instead of reading clean.
- Result states: detected, clean, unavailable.
- Interpretation: residue corroborates the property markers; a failed service scan reports reduced coverage.

### Shared property-area enumeration

- Observable signal: original property-area metadata, allocation holes, selected property serial and short read-only value residue.
- Producing subsystem: Bionic serialized system properties.
- Mechanism: share the SystemProperties capability's property_info context discovery and bounded stable area parser; retain existing CustomROM predicates. A separate bounded traversal of reachable property records in the same stable snapshot preserves independent serial/tail positives even if layout validation fails (including Error 810). Each area is opened under ordinary application permissions.
- References: bionic libc/system_properties/contexts_serialized.cpp and prop_area.cpp; system/core init/property_service.cpp; system/core/property_service/libpropertyinfoparser/include/property_info_parser/property_info_parser.h.
- Applicability: supported serialized areas and readable context catalog or directory.
- Visibility limits: inaccessible contexts and unstable snapshots may not be examined; property_info is not a list of all possible unregistered files.
- Result states: scanned context count, area and item observations, or unavailable.
- Interpretation: normal app scans on API 34/35/37 reported 140/144/136 areas with zero area/item anomalies. These are execution results, not a controlled positive or negative calibration.
