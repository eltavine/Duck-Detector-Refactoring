# Policy-based production probe scope

Reference scope: AOSP framework and SELinux policy implementation, with
platform-specific filesystem and procfs visibility constraints. This describes
the intended production probe boundary, not private device test sessions or a
guarantee for arbitrary modified OEM/root policies.

| Retired automatic probe | Reason |
| --- | --- |
| Three direct /data/adb rules | system/core/rootdir/init.usb.rc:12 creates /data/adb 0700 root root; file_contexts:623 labels adb_data_file, no ordinary app search grant. |
| Fixed shell paths from both process scopes | file_contexts:645 labels shell_data_file; isolated_app_all.te:34 suppresses search denials; no corresponding isolated search grant, unlike untrusted_app_all.te:58-59. Isolated observations were blocked; these low-value path rules are excluded from both scopes. |
| Random parent enumeration and restricted deep-shell carriers | init.rc:897 creates /data/local/tmp 0771 shell shell: ordinary app can search known children but cannot list default parent. No Sui-specific discovery is established by these operations. Restricted proc_net, cross-UID procfs and same-UID logs remain research only; own maps, FD and mounts remain in scope for other exact deployment artifacts. |
| Cross-UID procfs process scan | first_stage_init.cpp:358 mounts proc hidepid=2; device kernel fs/proc/base.c:745-777 checks ptrace and returns ENOENT/EPERM. Cross-UID process visibility is restricted and cannot be assumed to provide a Sui-specific observation. |
| ActivityManager process scan | ActivityManagerService.java:10818-10832 rejects isolated callers and filters normal callers via isGetTasksAllowed; ProcessList.java:4411-4418 excludes other UIDs absent privilege. |

AOSP untrusted_app_all.te:58-59 grants ordinary shell_data_file read
permissions; default DAC denies parent enumeration, not known-child
search. Known shell paths and random shell discovery are excluded. Native and Java own mountinfo, maps, fd links, legacy APK/DEX
historical residue, APEX artifacts, direct Binder, both ordinary legacy
carriers, historical isolated raw carrier and the two timing algorithms
remain. Removing direct private-path operations does not remove Sui
path tokens from app-visible mount records. Raw isolated legacy callbacks and native isolated mount snapshots remain platform-gated evidence sources.
The excluded research candidates are not part of the default scan.


### Follow-up source review

The normal Framework isolated broadcast restriction is not sufficient to
exclude an observation at a Sui interception point before dispatch. The
isolated Framework observation is retained independently, with the ordinary
parent's target-package absence check and original callback validation.
No Framework rejection is treated as a positive. The separate isolated
direct Binder observation does not depend on the broadcast layout or
optional legacy compatibility. Sui 09db352 added the direct isolated gate;
f7dd660 added the legacy isolated gate. Current negative observations do
not remove historically possible coverage.

Shell path discovery, including environment and command-line reads used only
for this purpose, is not part of the automatic detector.
