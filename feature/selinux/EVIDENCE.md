# SELinux evidence record

Status: reviewed

The SELinux detector asks whether SELinux is enforcing for this app, whether the loaded policy grants rules stock policy denies, and whether audit output looks rewritten. An enforcing, clean result means these checks saw nothing wrong, not that the policy is stock.

## Signals

### Enforcement status

- Observable signal: /sys/fs/selinux/enforce, getenforce, the selinuxfs mount and this process's context in /proc/self/attr/current.
- Producing subsystem: the kernel's SELinux LSM and selinuxfs.
- Mechanism: selinuxfs exposes the enforce node to all readers; a denied read while the domain is enforcing, or a labelled context, bound what the mode can be.
- References: kernel/common security/selinux/selinuxfs.c (enforce node mode) and security/selinux/avc.c (avc_denied only denies when enforcing); system/sepolicy private/domain.te (every domain may search selinuxfs and getattr its files); Android CDD 9.7 (global enforcing mode is required).
- Applicability: every supported release.
- Visibility limits: some devices deny reading enforce; a denied read proves enforcing only through the paradox rule, and a labelled context proves SELinux is enabled, not enforcing.
- Result states: enforcing, enforcing (paradox), permissive, disabled, not observable, unknown.
- Interpretation: permissive or disabled are compatibility departures reported as danger; an unresolved mode stays unknown rather than defaulting to enforcing.

### Dirty policy rules

- Observable signal: whether the loaded policy allows edges stock policy denies, such as untrusted_app to magisk binder call, system_server execmem, or `zygote -> system_lib_file:file execmod`.
- Producing subsystem: the loaded SELinux policy, queried through an app_zygote access oracle.
- Mechanism: the capability asks security_compute_av style questions from app_zygote, with a control edge stock policy allows and one it denies to prove the oracle answers.
- References: system/sepolicy private/app_neverallows.te, public/domain.te (`neverallow { domain -untrusted_app_25 -untrusted_app_27 } file_type:file execmod`), and the domain .te files for the stock expectations; capability/selinuxpolicy/EVIDENCE.md for the oracle and pinned BreZygisk/ReZygisk `sepolicy.rule` sources.
- Applicability: Android releases whose app_zygote can reach the oracle; see the capability record.
- Visibility limits: an oracle that fails its own controls is untrusted; its answers are shown at lower confidence.
- Result states: rule present, not observed, untrusted oracle, unavailable.
- Interpretation: a trusted oracle's allowed edge is danger or a policy observation, as each rule's text says; untrusted answers never exceed warning.

### Context validity

- Observable signal: whether non-stock root-tool or Zygisk contexts (including custom file types such as `u:object_r:zygisk_file:s0` and `u:object_r:yukizygisk_file:s0`) are valid in the loaded policy, and the native and Java app_zygote tracks that carry the checks.
- Producing subsystem: the loaded SELinux policy, queried by the selinuxpolicy capability's carriers.
- Mechanism: a context is valid only if the loaded policy defines its type, so non-AOSP root-tool domains and module-injected Zygisk file types show the policy was extended even when kernel-level SELinux hiding masks only `ksu` and `ksu_file`.
- References: kernel/common security/selinux/selinuxfs.c (sel_write_context); system/sepolicy for stock types; capability/selinuxpolicy/EVIDENCE.md for the pinned ReZygisk, NeoZygisk and YukiZygisk `sepolicy.rule` sources.
- Applicability: where a carrier can start.
- Visibility limits: a carrier that cannot start leaves the check unavailable; frameworks that label control sockets with built-in AOSP types such as `zygote_socket` instead of adding custom types do not trigger this signal.
- Result states: clean, valid root context, unavailable.
- Interpretation: a valid non-stock root or Zygisk context is supporting evidence of a modified policy, not identification of a specific framework.

### xxksu SELinuxFS ignored fourth-field access transaction probe

- Observable signal: the **same first three fields** of a legal
  `/sys/fs/selinux/access` query return a valid six-field AV answer with
  ordinary fourth-field suffixes `:inv:`, `:inv_file:`, and `:ksuX`,
  but return `EINVAL` when the otherwise ignored fourth field is
  `:ksu:` or `:ksu_file:`. The hidden candidate tails and their
  placebos have **identical byte lengths**.
- Producing subsystem: ACK 5.15 `sel_write_access` parses
  `sscanf("%s %s %hu")` (three tokens), ignoring any extra field.
  xxksu/backslashxx's `sh_simple_transaction_get` can instead scan
  the full transaction-page buffer via `ksu_should_destroy_context`
  before the native parser, rejecting a token outside the parsed query.
- Source evidence: `SelinuxHideAttrProbe`
  `app/src/main/cpp/selinuxfs_access_tail.cpp` and
  `docs/SELINUXFS_IGNORED_TAIL_PROBE_2026-11-24.md`;
  ACK 5.15
  [selinuxfs.c](https://github.com/aosp-mirror/kernel_common/blob/android13-5.15-2025-01_r1/security/selinux/selinuxfs.c),
  xxksu
  [selinux_hide_arm64.c](https://github.com/backslashxx/KernelSU/blob/9a02a5c1e552fb21cdb505c3c0428901eca43848/kernel/feature/selinux_hide_arm64.c)
  and
  [selinux_hide.h](https://github.com/backslashxx/KernelSU/blob/9a02a5c1e552fb21cdb505c3c0428901eca43848/kernel/feature/selinux_hide.h).
- Reachability: the **app_zygote preload parent**, not an isolated
  service child, with app UID, `u:r:app_zygote:s0` (including MLS),
  enforcing SELinux and `Seccomp: 2`, through a fresh `O_RDWR`
  transaction FD per query. Actual App Zygote permission and successful
  three-field `/access` oracle were observed on Xiaomi 13. No root or
  SELinux SID change is required in the APK.
- Controls and classification: require four complete alternating-order
  repetitions of the same `source target process_class` prefix,
  `base`, both equal-length placebos, and `:ksuX` to write/read
  successfully and return **exactly the same six-field AV text**.
  An invalid *source* must return `EINVAL`. **Only** if both
  `:ksu:` and `:ksu_file:` tails return precisely `-1/EINVAL`
  in all four repetitions, report the strong parser/scanner mismatch
  (Danger). Both hidden tails succeeding is `not observed` with
  `isSecure=null`; mixed/unexpected responses, failed controls,
  missing/duplicate records and denied access are inconclusive or
  unavailable, never clean or danger.
- Controlled real-device evidence: probe repository has two
  ON → OFF → OFF → ON sequences, eight independent App Zygote parents,
  16 observations per state and tail. ON rejects both hidden tails;
  OFF accepts both; normal tails succeed throughout. This is a
  same-device xxksu version observation, **not** an independent Duck
  APK real-device acceptance test or cross-device false-positive bound.
  Duck's parser regression tests now also replay **four real ON and
  four real OFF observations** retained from the Probe logs, with only
  logcat framing and unused exploratory cases omitted. The fixtures
  preserve recorded errno, byte counts, AV responses and the ON/OFF
  seqno difference (1 versus 9), and the requested three-field query
  prefix is reconstructed from the captured carrier and process-class
  index. Native compilation, Debug APK assembly and SELinux feature/
  capability unit tests succeeded; APK-level ON/OFF verification on
  a target running this xxksu revision remains outstanding.
- Relationship: the `/context` embedded-NUL tail and old same-FD
  channels may expose related hiding mechanisms. Their results are
  separate diagnostic rows but cannot automatically be treated as
  statistically independent root evidence. No negative observation
  proves absence of SELinux Hide.
- Mechanism: the stock three-token /access parser ignores the fourth
  field, but the tested Hide scanner matches tracked type names in the
  complete input buffer before the parser consumes it.
- References: kernel/common security/selinux/selinuxfs.c
  (sel_write_access), backslashxx KernelSU kernel/feature/selinux_hide_arm64.c
  and kernel/feature/selinux_hide.h at 9a02a5c1.
- Applicability: the enforcing, seccomp-filtered App Zygote parent can
  open and write /access with its own valid context and process class.
- Visibility limits: access permissions and scanner implementations
  differ across devices; missing or inconclusive observations cannot
  exclude SELinux Hide.
- Result states: ignored-tail rejection observed (Danger), no rejection
  observed (informational), inconclusive, permission limited or unavailable.
- Interpretation: a repeated parser/scanner mismatch is strong evidence
  of input interposition on the tested implementation, not universal
  identification of KernelSU or root.

### xxksu SELinuxFS /context embedded-NUL tail probe

- Observable signal: a valid current App Zygote context followed by an
  embedded NUL and an equal-length benign suffix succeeds and reads back
  the same canonical context, while a suffix containing `:ksu:` or
  `:ksu_file:` after the first NUL returns EINVAL.
- Producing subsystem: SELinuxFS context transaction and xxksu's
  length-bounded SELinux Hide type scanner.
- Mechanism: ACK's `sel_write_context` validates the C-string context
  before the first NUL, but the tested `ksu_should_destroy_context`
  examines bytes in the entire copied transaction page and can reject
  a tracked type token beyond the parser boundary.
- References: kernel/common `fs/libfs.c`,
  `security/selinux/selinuxfs.c` (sel_write_context),
  `security/selinux/ss/services.c` (context parsing), and
  backslashxx KernelSU `kernel/feature/selinux_hide_arm64.c` and
  `kernel/feature/selinux_hide.h` at 9a02a5c1.
- Applicability: SELinux enforcing and an App Zygote preload parent
  under the app UID, verified MLS context and seccomp mode 2 with
  permission to open/write/read `/sys/fs/selinux/context`.
- Visibility limits: missing App Zygote permissions, different context
  parsers or Hide scanner versions can change this signal. The matched
  Xiaomi 13 ON/OFF evidence does not establish cross-device coverage.
  The parent collected /access and /context cases in one run, and both
  findings share the same scanner; they are not independent root evidence.
- Result states: four-round hidden suffix EINVAL with all matching
  benign controls (Danger); all suffixes accepted (informational);
  permission limited, unavailable or inconclusive.
- Interpretation: only a complete four-round experiment with a valid
  baseline, exact canonical replies for the same context, equal-length
  negative controls, the `:ksuX` partial-match control and both
  hidden tails returning EINVAL establishes a parser/scanner mismatch.
  A negative result does not exclude SELinux Hide or other root tools.
  Controlled ON/OFF raw evidence is in the
  SelinuxHideAttrProbe 2026-11-24 ignored-tail research record; Duck
  replays its ON and OFF observations as parser fixtures.

### xxksu SELinuxFS same-FD transaction-state probe

- Observable signal: **one file descriptor**, opened as `O_WRONLY` to
  `/sys/fs/selinux/context`, accepts a second query after a first query
  of `u:r:ksu:s0` or `u:object_r:ksu_file:s0` returns `EINVAL`.
  On the stock `simple_transaction_get()` path, the first write consumes
  the descriptor even if SELinux subsequently rejects the invalid context:
  the second query returns `EBUSY` (`16`).
- Producing subsystem: Android common kernel `fs/libfs.c`
  `simple_transaction_get()` and SELinux `selinuxfs.c`
  `selinux_transaction_write()`. The xxksu (backslashxx fork) ARM64
  `sh_simple_transaction_get()` hook (and generic write-hook fallback)
  can reject a hidden context with `EINVAL` **before** creating
  `file->private_data`.
- Mechanism: stock `selinux_transaction_write()` calls `simple_transaction_get()`
  before validating the supplied context. The helper records a transaction in
  `file->private_data`, so a second write on that FD returns `EBUSY` even if
  the first label was invalid. The observed hide-hook early return instead
  skips that transaction allocation for a targeted label.
- References: Android Common Kernel (`kernel/common`) GKI 5.15,
  [Android common GKI 5.15 libfs](https://github.com/aosp-mirror/kernel_common/blob/android13-5.15-2025-01_r1/fs/libfs.c#L839-L868),
  [Android common GKI 5.15 SELinuxFS transaction](https://github.com/aosp-mirror/kernel_common/blob/android13-5.15-2025-01_r1/security/selinux/selinuxfs.c#L875-L900),
  [xxksu ARM64 hook](https://github.com/backslashxx/KernelSU/blob/9a08f36d37b053392c52b112edb951c5a8ec32ff/kernel/feature/selinux_hide_arm64.c),
  [generic fallback](https://github.com/backslashxx/KernelSU/blob/9a08f36d37b053392c52b112edb951c5a8ec32ff/kernel/feature/selinux_hide.c).
- Applicability: observed on Android 14 / ARM64 / GKI 5.15 with the specified
  backslashxx xxksu SELinux Hide implementation. Collected in the
  **App Zygote parent preload** under its
  actual UID and full MLS label. It reads its own label and verifies
  enforcing=1; it does not use root, xxksu commands, change SID,
  or update policy. It first requires `valid→valid` =
  `success→EBUSY`, `invalid→invalid` =
  `EINVAL→EBUSY`, and `invalid→valid` =
  `EINVAL→EBUSY`. Each pair uses a fresh FD, with no close or reopen
  **between** the two writes. Unexpected errors, missing carrier or
  incorrect controls are `unavailable/inconclusive`, never negative.
- Visibility limits: requires a functioning App Zygote parent with an app UID,
  verified `app_zygote` context, enforcing SELinux, and write access to
  `/sys/fs/selinux/context`. A failed open, denied write, missing carrier,
  unexpected stock transaction control, or a different kernel/hook path
  cannot establish an absence of hide behavior.
- Result states: positive for a candidate when `candidate→valid` =
  `EINVAL→success` **and** `candidate→invalid` =
  `EINVAL→EINVAL`. Either tested candidate alone establishes a strong
  positive (Danger) once all stock transaction controls pass, even if
  the other candidate returns an unfamiliar errno. Native and Kotlin
  both follow this any-candidate rule; Kotlin verifies the raw writes
  rather than trusting the native summary text. Stock
  `EINVAL→EBUSY` and Hide OFF `success→EBUSY` are reported
  **not observed**, not proof of a secure/rootless device. Unavailable or
  inconclusive is reported when the carrier, controls, or required write
  outcomes cannot be verified and no complete positive is established.
- Real device observation (2026-11-23): Xiaomi 13 (`fuxi`,
  Android 14, AArch64, GKI 5.15.170), reporting xxksu manager
  v3.3.1+55 and `selinux_hide` feature ID 4. One initial ON,
  then OFF→ON→OFF→ON; all five App Zygote PIDs were distinct,
  all native preflight controls passed, and both candidate contexts
  switched between `success→EBUSY` (OFF) and
  `EINVAL→success/EINVAL` (ON). The exact loaded in-kernel commit
  was not independently attested, and no kprobe was used.
- Negative comparison (2026-11-24): the owner reported reflashing the same
  Xiaomi 13 to official KernelSU. The reference probe APK ran an
  ON→OFF→OFF→ON sequence with four fresh App Zygote parents; all stock
  transaction controls passed. Both `ksu` and `ksu_file` candidates returned
  `EINVAL→EBUSY` with Hide ON and `success→EBUSY` with Hide OFF, for both
  valid and invalid second inputs. Every run reported `NO_BYPASS_OBSERVED`.
  Official provenance was user-reported; the loaded kernel/module commit
  was not independently authenticated. These results apply to that phone
  and tested binary, not all official KernelSU versions. They show that
  Hide can preserve normal FD transaction consumption; the first-write
  success/EINVAL difference remains observable under the controlled toggle.
  Source: reference repository `SelinuxHideAttrProbe` at commit
  `788e6196984c3d60975f36f1af3f86036cf5cfd8`, with raw results in that
  repository's `debug-results/fdreuse_20261124_001104_507634.log`.
- Interpretation: **strong, implementation-specific App Zygote
  transaction-state anomaly** (Danger) when controls pass. This is
  not a universal xxksu/root fingerprint; other kernels may
  implement equivalent early returns, and forks can preserve the
  transaction semantics. These observations share the SELinuxFS
  surface with the context validity oracle and are not independent
  evidence of a separate compromise.

### KSU context query timing

- Observable signal: paired elapsed times for `u:r:ksu:s0` and the invalid control
  `u:r:inv:s0`, with a separate result row for each interface.
- Producing subsystem: SELinux context queries through the selinuxfs `context` transaction
  and SELinux setprocattr writes through `/proc/self/attr/current`.
- Mechanism: the dedicated app zygote uses DirtySepolicy's write-only selinuxfs transaction
  and runs the setprocattr measurement in a disposable child. Both measurements use the ARM64
  Generic Timer reader shared by SELinux and TEE. The sampling thread attempts to pin to CPU 0
  and restores its affinity afterward. It runs 32 warmup pairs and nine batches of 1,500 pairs,
  with the KSU write immediately followed by the control write. Each paired difference with
  magnitude below 40 ns is set to zero before computing direction counts, means and the median.
- References: [Arm Generic Timer guide](https://developer.arm.com/documentation/102379/latest/),
  [AOSP context query implementation](https://android.googlesource.com/platform/external/selinux/+/a273733/libselinux/src/check_context.c),
  [Android common kernel SELinux hooks](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/hooks.c),
  [AOSP app zygote policy](https://android.googlesource.com/platform/system/sepolicy/+/refs/tags/android-15.0.0_r1/private/app_zygote.te).
- Applicability: requires the app zygote carrier and a readable ARM64 timer. Setprocattr also
  requires enforcing mode, unchanged child identity and a complete child report.
- Visibility limits: the setprocattr control must return EINVAL and the candidate may return
  EINVAL or EACCES. A successful or short write stops sampling. Scheduling, policy lookup and
  cache behavior can affect elapsed time. Setprocattr timing can reflect either rejection during
  context conversion or denial of a transition after conversion.
- Result states: timing anomaly, threshold not met, or unavailable on hardware, query or child failure.
- Interpretation: Danger appears when either direction (`A>B` or `A<B`) exceeds three times the
  sum of the opposite direction and `A=B`, using counts summed across all nine batches. The row
  also reports the per-pair median and mean, including the trimmed mean in details, and the
  positive, negative and equal pair counts for each batch.

### Policy reload and status page

- Observable signal: the app_zygote seqno oracle: the status page's policyload counter against the access oracle's sequence number, and whether reading the status page killed the disposable child that read it.
- Producing subsystem: selinuxfs's status and access nodes, read through the selinuxpolicy capability's app_zygote carrier.
- Mechanism: a policy reload after boot, as root tools do to inject rules, leaves the two counters apart; a hook on the status node's open handler breaks its mapping, and the read kills the reader.
- References: kernel/common security/selinux/selinuxfs.c (status and access nodes); capability/selinuxpolicy/EVIDENCE.md (Policy reload and process context, Status page mapping).
- Applicability: where the app_zygote carrier starts; the oracle needs android:zygotePreloadName.
- Visibility limits: an odd sequence was read mid-update; a status page that was not read leaves the oracle unavailable.
- Result states: clean, seqno split, status page faulted, info, unavailable.
- Interpretation: a seqno split and a faulted status page are danger: the first shows a policy reload after boot, the second a status node whose kernel handler was altered. Info and unavailable leave the verdict to the other checks.

### Audit integrity

- Observable signal: whether a controlled AVC denial appears in app-readable auditd logs, whether allow or rewrite markers appear, and auditpatch module residue.
- Producing subsystem: logd's audit buffer and libselinux's callback in this process.
- Mechanism: a module that rewrites logd's audit output leaves the controlled denial missing, altered or tagged.
- References: system/sepolicy private/file_contexts (/data/adb is adb_data_file, not searchable by apps). Discovery only for the ZN-AuditPatch residue paths and log markers.
- Applicability: devices where the app can read its own audit events.
- Visibility limits: AOSP does not guarantee that apps see matching audit events; residue under /data/adb is not observable from apps.
- Result states: clear, residue, exposed, tampered, inconclusive; residue rows can be not observable.
- Interpretation: tampering is warning or danger; absence of residue or events is inconclusive.

### Policy analysis

- Observable signal: the policy version, dangerous types and permissive domains visible through selinuxfs.
- Producing subsystem: the loaded policy's exported metadata.
- Mechanism: a policy version below the release's minimum, root-tool types or permissive domains indicate a modified or debug policy.
- References: kernel/common security/selinux/selinuxfs.c for the exported nodes. Discovery only for the list of root-tool types.
- Applicability: readable only where selinuxfs grants the app those nodes.
- Visibility limits: unreadable nodes leave the analysis partial.
- Result states: strong, minor drift, review, weak, unreadable.
- Interpretation: permissive domains and dangerous types are warning or danger; unreadable fields are support.

### SID-table query consistency

- Observable signal: the selinuxpolicy capability's paired context-query/attr-current SID-table counter observations, repeated twice with four distinct canonical stock contexts per round.
- Producing subsystem: SELinux context registration in the current policy, compared across selinuxfs/context and the process attribute handler; see the capability's SID-table registration experiment.
- Mechanism: a query that only inserts into a backup SID table can accept a context without increasing live entries; a later attr/current write passed to the original handler can insert that same context into the live table even when its transition is denied. Both rounds must show context delta 0, attr delta 4, repeat delta 0, unchanged control/idle counts, an accepted carrier label, malformed context and attr/current controls rejected with EINVAL, successful canonical queries, issued attr writes rejected with EACCES, unchanged child identity and eight distinct candidates. The attr/current control is what places those EACCES rejections after context conversion; EPERM is not accepted because `proc_pid_attr_write` can return it before the SELinux hook runs. The alternate complete pattern (context delta 4, attr delta 0, repeat delta 0) is only "no discrepancy observed". Every other pattern is inconclusive.
- References: ACK [selinuxfs.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/selinuxfs.c) (`sel_write_context`) and [hooks.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/hooks.c) (`selinux_setprocattr`); the other pinned ACK/AOSP references in capability/selinuxpolicy/EVIDENCE.md; [KernelSU a810677b847ba564c5f9d3fa0fbabe54794b8eef](https://github.com/tiann/KernelSU/commit/a810677b847ba564c5f9d3fa0fbabe54794b8eef) and its parent `24d9bc3`, `kernel/feature/selinux_hide.c` (`my_write_context`, `my_write_access`, `my_setprocattr`). The parent routes app UID queries to a backup policy without global registration; the fix adds global conversions. This implementation measures context/attr paths, not the access path.
- Applicability: gated by the capability's carrier, interface and canonical context checks. The counter pattern is intended to expose unsynchronized query/registration implementations; KernelSU with hiding disabled or with this synchronization fix can behave like stock. KernelSU's SELinux hiding is opt-in: `ksu_selinux_hide_enabled` defaults to false, and enabling it fails with "please save feature and reboot" until a backup policy was captured at boot, which is dropped again when hiding stays off. The unsynchronized hooks (`my_write_context` answering app UIDs from the backup policy, `my_setprocattr` passing stock-valid labels to the original handler) ship in releases [v3.2.5](https://github.com/tiann/KernelSU/blob/b0bc817b4e966aa6aa830834eaf6ef765d821d40/kernel/feature/selinux_hide.c) and [v3.3.0](https://github.com/tiann/KernelSU/blob/932014ab5b2c9b74a3d11e2ec4d17dd10fc9442e/kernel/feature/selinux_hide.c); neither contains a810677. Among forks, KernelSU-Next carries the synchronization in [e01796b9](https://github.com/KernelSU-Next/KernelSU-Next/commit/e01796b94097e6bef8dffadcaacd78cfff1c18c6), while SukiSU-Ultra's file was last changed in [cf785ef9](https://github.com/SukiSU-Ultra/SukiSU-Ultra/blob/cf785ef9d681ac400848599c2f59e49f677bfd07/kernel/feature/selinux_hide.c) without it. These are source observations at the cited revisions; KernelSU forks/releases are not classified by version strings.
- Visibility limits: total entries are global, random candidates are not proven fresh, and a hidden reload or other processes can imitate/mask a paired pattern. Controls reduce ambiguity but cannot make these observations independent or authoritative. Control failures, missing/older payloads, permissions and incomplete measurements are not negative results.
- Result states: repeated discrepancy observed, no discrepancy observed, not collected, unsupported, permission limited, unavailable, inconclusive.
- Interpretation: repeated discrepancy is warning-level supporting evidence only, never KernelSU identification, root proof or a danger verdict. It ranks below the danger findings, a trusted dirty-policy rule hit and an untrusted carrier, and above the reduced-coverage carrier state, so that info-level state cannot hide it. Only a discrepancy adds a summary sentence and an impact item; no discrepancy observed and all failure/coverage states stay in informational method rows. This shares SELinux mechanisms with the context/access/seqno observations and is not counted as another independent root indicator.

Initial validation is source review plus JVM and injected native regression tests. Real
stock/pre-fix/fixed-kernel device measurements have not been obtained. The row and export
state the global-statistics limitation and the retained preload capture time; no sensitivity,
false-positive rate or coverage of all Android kernels is claimed.

### Experimental App Zygote AVC lookup profile

- Observable signal: the selinuxpolicy capability's per-batch AVC lookup deltas for payloads A and B (four rounds of 4096 rejected attr/current writes each, on one pinned CPU), its collection state and the paired timing medians.
- Producing subsystem: the SELinux attr/current handler and the AVC's per-CPU statistics, measured in a disposable child of the app_zygote preload; see the capability's App Zygote AVC lookup counters record.
- Mechanism: only a collected snapshot is classified. A payload costs one lookup per write when every batch lies in [1, 1.1] x 4096 lookups and two when every batch lies in [2, 2.1] x 4096; anything else, including rounds that disagree, is unclassified. Extra activity on the CPU and the counter reads only add lookups, so the bands allow a tenth above each count and nothing below it. A≈1/B≈1 is the stock handler's count; A≈1/B≈2 and A≈2/B≈2 mean an extra AVC query on the write path. Timing is shown but never classified, because the stock handler already treats the payloads differently.
- References: capability/selinuxpolicy/EVIDENCE.md (App Zygote AVC lookup counters) for the pinned ACK, AOSP and KernelSU sources and the source-derived lookup table; ACK [hooks.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/hooks.c) (`selinux_setprocattr`) and [avc.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/avc.c) (`avc_lookup`).
- Applicability: wherever the capability collected counters; see its record. The AVC carrier gate permits app_zygote MLS category suffixes, while full-label identity changes still invalidate collection. The KernelSU shapes in its table come from source review at the cited revisions, not from device measurements, and forks or later revisions can differ.
- Visibility limits: the counter is shared by every task on the CPU and does not show which code made a query, so a profile cannot attribute the extra lookup to KernelSU or to any tool. A≈1/B≈1 cannot exclude hooks that query only after their own parse fails, which includes KernelSU from df03912 with hiding enabled. Missing counters, permission limits and failed collection are coverage gaps, not negative results.
- Result states: A≈1/B≈1, A≈1/B≈2, A≈2/B≈2, unclassified (typed as `SelinuxAvcLookupProfile`); not collected, timing only, permission limited, unsupported, unavailable, inconclusive (`SelinuxAvcLookupCollection`).
- Interpretation: informational only. A≈1/B≈2 and A≈2/B≈2 add one informational impact line; every reading stays an informational method row and never changes the card's status, verdict or summary, and A≈1/B≈1 is shown as not clean. This shares the attr/current path with the controlled context-write and timing observations and is not counted as an independent root indicator.

### App Zygote invalid-context timing (experimental)

Current contract: a lightweight disposable child verifies the B/A EINVAL controls
before the unpinned preload parent collects 32 warmup and 512 AB/BA pairs. The full
pinned AVC child runs afterward. The parent accepts pairs whose sampled CPU
endpoints match each other, independently of the entry CPU. A switch between
completed pairs is permitted without changing affinity, matching the standalone
PoC. Endpoint checks cannot detect an unobserved move away and back.
A completed parent sample is retained even if the later optional AVC child fails.
Its own errors, identity checks, medians and completion state determine usability.

An eligible completed parent's paired lower median determines its direction:
greater than zero is Positive (Danger), exactly zero is Baseline, and less than
zero is Negative. Block signs and A-slower counts are diagnostics only for complete
samples. A migration-only partial result can also raise Positive when its error
is EAGAIN, accepted and migrated pairs sum to 512, at least 256 pairs remain,
the paired median is positive, and at least 90% of accepted pairs have A slower
than B. Other incomplete, erroneous, missing and legacy samples remain inconclusive
or unavailable, not negative.
Positive timing describes an observed anomaly rather than attributing it to any
particular root tool or modified kernel.
Stock GKI already parses A but skips B before credential allocation, so it supplies
no guaranteed timing sign. Observed cross-CPU direction changes reinforce that
limitation. No matched stock/OEM/kernel calibration is available to justify a
universal positive-sign hiding verdict.

The preflight limits obvious fault/permission failures to a disposable child; it
does not prove that an arbitrary modified handler will behave identically in the
live parent. Parent writes are synchronous and have no interruptible syscall
deadline. The host acquisition and bootstrap tests target the standard unminified debug APK.
A minified release instrumentation target needs its own reviewed test/keep-rule
setup; copying duplicate runtime JARs into every test classpath is not used.
No new physical-device measurements accompany the current consistency
and evidence-retention changes; host/JVM tests validate their control flow only.

- Observable signal: 512 alternating AB/BA timings in the actual preload parent, after 32 warmup pairs and a disposable-child preflight, before the full AVC workload. A is the deliberately invalid type `u:r:__selinux_hide_probe_invalid__:s0`; B changes only its first byte to a newline. Every write must fail with EINVAL. `CLOCK_MONOTONIC_RAW` brackets each write separately; even-sized medians use the lower-middle element `(n - 1) / 2`. PID, observed CPU endpoints, paired median, A-slower count and sixteen ordered block medians are retained. The later pinned child's independent timings and counters remain diagnostic; partial samples retain medians without becoming a completed measurement.
- Producing subsystem: App Zygote preload, procfs attr/current, the SELinux LSM context parser and scheduler/clock observations.
- Mechanism: equal-length invalid-type and newline-prefixed writes exercise different stock paths; an altered dual-policy parser can change their relative cost. EINVAL controls and unchanged parent identity gate all measurements. All 512 valid within-pair same-CPU samples use the paired median sign; migration-only partial observations may be Positive only under the stricter 90%-A-slower safeguard. They do not attribute its cause.
- References: [ZygotePreload API](https://developer.android.com/reference/android/app/ZygotePreload); ACK [android13-5.15-2025-01_r1 hooks.c](https://android.googlesource.com/kernel/common/+/refs/tags/android13-5.15-2025-01_r1/security/selinux/hooks.c) (`selinux_setprocattr`), and the KernelSU source revision linked below. The stock source converts A before credential allocation but skips conversion for B, so no timing-sign guarantee follows from these paths.
- Applicability: Linux 5.10 or newer, API >=29, application UID >=10000, app_zygote context with a field-bounded optional MLS category suffix, readable enforcing state and EINVAL controls. Kernels older than Linux 5.10 skip the parent timing preflight and sample and omit its report row. Collection changes no affinity; sampled endpoints must match within each pair but may differ between pairs. The cited GKI 5.15 comparison and device measurements do not certify other OEMs, kernel revisions or CPU classes.
- Visibility limits: scheduling, power state, caching and OEM policy/implementation can change costs. Sampled CPU endpoints cannot observe a migration away and back between reads. The synchronous parent syscall has no interruptible timeout; a successful child preflight cannot prove identical handling in every modified kernel. AVC counters and timing share a carrier and are not independent root evidence.
- Result states: positive direction, zero baseline, negative direction, inconclusive, unavailable. Positive timing raises a Danger anomaly; missing and legacy parent records cannot become measured negatives. Later child counter failures retain the separate completed parent evidence.
- Provenance: [GKI 5.15 hooks.c](https://github.com/aosp-mirror/kernel_common/blob/android13-5.15-2025-01_r1/security/selinux/hooks.c#L6542-L6684) first checks PROCESS__SETCURRENT. A fails during the invalid-type SID conversion, while B skips conversion then runs prepare_creds and abort_creds because its SID is zero; [GKI 5.15 cred.c](https://github.com/aosp-mirror/kernel_common/blob/android13-5.15-2025-01_r1/kernel/cred.c#L255-L303) shows allocation, copying and LSM preparation. [KernelSU #3877 / 2697f36f](https://github.com/tiann/KernelSU/blob/2697f36fc8ec10ab73e97ec1724e0f3212116ba2/kernel/feature/selinux_hide.c#L232-L310) retains the early AVC check while [its dual-policy parser](https://github.com/tiann/KernelSU/blob/2697f36fc8ec10ab73e97ec1724e0f3212116ba2/kernel/feature/selinux_hide.c#L603-L768) duplicates the input and resolves both sets of user, role and type symbols. The invalid-type candidate fails before MLS and SID registration.
- Interpretation: the paired median of a completed parent classifies timing direction; an eligible migration-only partial parent can establish Positive with 90% A-slower support. Other incomplete or malformed parent samples remain inconclusive; missing/legacy parent records are unavailable. A failure in the later AVC child does not erase valid parent evidence. Positive timing raises a Danger anomaly but cannot identify a particular tool; zero and negative timing cannot prove a clean environment.
- Limitations: the 16 blocks come from one parent sample in one retained preload; they are not independent carriers. Stock GKI supplies no guaranteed sign, and complete samples have changed direction across CPUs and workload order. Scheduling, caches and OEM behavior can therefore dominate the observation. Timing and AVC results share the same kernel path and are not independent evidence.
- Validation: host-native and JVM regressions cover preflight failures, within-pair CPU changes, allowed between-pair CPU changes, incomplete samples, serialization and retention when child collection fails. Limited physical-device testing exposed both carrier startup failures and CPU-dependent directions. Matched stock/modified measurements across devices remain required before assigning detection significance.

### Controlled attr/current recognition and ordinary-app timing

- Observable signal: repeated candidate-context refusal classes with preceding/following malformed and stock controls in the app_zygote child, plus the existing ordinary-app paired timing samples.
- Producing subsystem: procfs and SELinux context conversion/permission checks; the capability owns controlled writes, while this feature owns ordinary-app timing and evidence interpretation.
- Mechanism: only a complete controlled result with two issued EACCES refusals classifies a candidate as recognized. Repeated EINVAL only says the tested label was not recognized through this path. Timing compares A (the running context) and B (equal length with leading newline), requiring matching EACCES refusals; a payload-sensitive difference may reflect extra processing, scheduling, auditing or a hook. A timing threshold is not an architectural guarantee.
- References: Android Common Kernel [hooks.c](https://android.googlesource.com/kernel/common/+/783025351c5fb3bcb4591d8fc61cbbd709aa4bcf/security/selinux/hooks.c) (`selinux_setprocattr`); capability/selinuxpolicy/EVIDENCE.md for additional ACK/AOSP controls and version-matched source; KernelSU [df03912](https://github.com/tiann/KernelSU/commit/df03912f70d92ff2aa9762ef82d607033d37e1da), [parent ab23091](https://github.com/tiann/KernelSU/blob/ab23091edfeddc774e1e880b0919b211808a193e/kernel/feature/selinux_hide.c), [3f388ef](https://github.com/tiann/KernelSU/commit/3f388ef137c78e1ca0c92c0ada3b8717cdcc4302) and [a810677](https://github.com/tiann/KernelSU/commit/a810677b847ba564c5f9d3fa0fbabe54794b8eef).
- Applicability: determined by source mechanisms and runtime controls, not package or KernelSU version strings. SELinux hiding is optional; a hidden backup policy can suppress recognized live types. Source-derived coverage is separated below; it has not been established by paired device measurements.
- Visibility limits: a failed carrier, SETCURRENT denial, open error or missing control cannot become a positive or negative integrity finding. Legacy uncontrolled records are informational. A stable timing difference does not prove a hook or identify KernelSU; earlier hook implementations can have no A/B difference. Shared SELinux mechanisms are not independent root indicators.
- Result states: context recognized, tested contexts not recognized, permission limited, unsupported, unavailable, inconclusive (typed as `SelinuxProcAttrCurrentVerdict`); experimental timing candidate, no reproducible asymmetry, unavailable.
- Interpretation: a controlled positive context-recognition result remains a warning. The existing ordinary-app timing candidate retains its separate Danger policy; App Zygote timing direction is informational and does not change integrity status. Neither identifies KernelSU or proves root. No negative observation implies absence of KernelSU or policy modifications: "tested contexts not recognized" and every failed collection state add one informational impact line that says so, and the raw per-write record stays in the method row.

| KernelSU source interval / configuration | Source-derived expectation for retained probes |
| --- | --- |
| Hiding disabled | Live root contexts may be recognized by existing context queries and controlled writes. A valid context still does not identify the installed tool. |
| Hiding enabled, before `3f388ef` adds the attr hook | Original attr/current conversion can expose live-valid candidates while selinuxfs queries answer against the backup. Controlled writes can support recognition. |
| `3f388ef` through the parent of `a810677` | Backup validation hides added root contexts. The existing two-round SID-table registration experiment targets the unsynchronized context-query/attr registration discrepancy. |
| `a810677` through `ab23091`, hiding enabled | Synchronization removes that SID-table signature and backup validation hides added contexts. Ordinary-app SETCURRENT denial occurs before payload parsing. No reliable coverage is claimed for this gap. |
| `df03912`, hiding enabled | A stock-valid A reaches backup parsing before original SETCURRENT refusal; leading-newline B skips parsing. Existing timing can seek this difference, but source ordering does not establish a measurable or unique signature. |

The intervals describe the cited source paths, not all releases, forks, backports or future changes.
Other root probes in the repository retain their own contracts; package visibility, seccomp-blocked
supercalls and manager inotify behavior do not close this coverage gap. Draft validation must
record Android/API, kernel revision/configuration, ABI, enforcing state, hiding setting, raw control
and candidate errors, child outcome and preload capture age on each stock/modified device.

### Status mmap ABI conformance

- Observable signal: a granted two-page shared mapping, shared mapping at page offset 1, writable private mapping, or mprotect adding write permission to a read-only one-page private baseline on the status node.
- Producing subsystem: selinuxfs's `sel_mmap_handle_status`, observed through the selinuxpolicy capability's app_zygote carrier.
- Mechanism: the reviewed upstream handler requires one page at offset 0, rejects `VM_WRITE`, and clears `VM_MAYWRITE`. The private baseline preserves `VM_MAYWRITE` through VFS setup so the final mprotect request can examine the handler's clearing behavior. A shared baseline on an `O_RDONLY` descriptor would lose that flag before the handler and cannot test this constraint.
- References: ACK [5.10 selinuxfs.c](https://android.googlesource.com/kernel/common/+/a3431a2d02cd16bb212f7839cfa0934ce2a367ff/security/selinux/selinuxfs.c), [6.1 selinuxfs.c](https://android.googlesource.com/kernel/common/+/31addbff5e86095b5ee63a5d6446d7e76000bbc0/security/selinux/selinuxfs.c), and [6.1 mmap.c](https://android.googlesource.com/kernel/common/+/31addbff5e86095b5ee63a5d6446d7e76000bbc0/mm/mmap.c); the capability evidence record pins the mprotect, remapping and SELinux permission sources. Discovery only: [KernelPatch selinux_hide.c](https://github.com/bmax121/KernelPatch/blob/f36f3d1377004871f8c964f7cd3276712eeba943/kernel/patch/common/selinux_hide.c). No code is copied from it.
- Applicability: where the app_zygote carrier starts and can reach the status node, with device mapping behavior matching the reviewed ACK contract. Sizes and offsets use the runtime page size. Vendor differences require device validation.
- Visibility limits: unavailable open/baseline mapping is not negative evidence. An incomplete run without a grant is inconclusive; a grant reported before later child failure remains positive evidence. A conformant replacement handler, other hiding mechanisms, and rejections by other kernel or permission checks are not excluded by a negative observation.
- Result states: ABI violation, no violation observed, unavailable, inconclusive. A violation can coexist with an incomplete request set and a recorded failure reason.
- Interpretation: a confirmed ABI violation raises the method row and SELinux card to danger, even when later requests are unevaluated. Details name the granted requests and explain any incomplete request set. A completed negative run is labeled "No violation observed"; unavailable and inconclusive rows stay informational. This is evidence of mapping behavior, not proof of a specific modification. No granted mapping is dereferenced.

### TIOCSTI ioctl boundary (ordinary app)

- Observable signal: the errno and return value of `TIOCSTI` issued on an app-created pty slave after `open("/dev/ptmx")`, `TIOCGPTN`, `TIOCSPTLCK` and `open("/dev/pts/<n>")`, together with the process UID, `/proc/self/attr/current` and `TracerPid`.
- Producing subsystem: the SELinux LSM's ioctl extended-permission check on `devpts:chr_file`, reached from the ordinary app process's `untrusted_app` domain.
- Mechanism: AOSP `private/domain.te` grants `allowxperm domain devpts:chr_file ioctl unpriv_tty_ioctls` and `neverallowxperm * devpts:chr_file ioctl TIOCSTI`; `private/app.te` allows `appdomain devpts:chr_file { getattr read write ioctl }`; `public/te_macros` repeats the neverallowxperm in `create_pty()`. A stock enforcing app therefore receives `EACCES` from the xperm check; a non-EACCES errno or a successful ioctl means SELinux did not deny it. Current bionic app seccomp policy is syscall-level and carries no ioctl request filter (`SECCOMP_ALLOWLIST_APP.TXT` / `SECCOMP_BLOCKLIST_APP.TXT`).
- References: [AOSP private/domain.te](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/domain.te), [private/app.te](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/app.te), [public/te_macros](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/public/te_macros), [public/ioctl_defines](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/public/ioctl_defines), [bionic libc/Android.bp](https://android.googlesource.com/platform/bionic/+/refs/heads/main/libc/Android.bp), and Linux tty `TIOCSTI`/`legacy_tiocsti` semantics (Discovery only for the specific ACK branch behaviour, which has not been verified on device).
- Applicability: ordinary app UID (>=10000) running in `u:r:untrusted_app*`, with a readable `TracerPid` and a completed pty setup. Privileged SDK hosts and other app domains stay inconclusive.
- Visibility limits: `TracerPid` nonzero or unreadable, UID below 10000, or any pty setup failure yields unavailable/inconclusive rather than a negative result. Kernel 6.2+ `legacy_tiocsti` may return `EPERM` when SELinux does not deny, so a non-EACCES errno does not identify the cause; permissive mode produces the same non-EACCES outcome and is attributed to the mode. `EACCES` does not prove an unmodified policy, and `TIOCGPTN`/`TIOCSPTLCK` allowlist membership has not been verified on a device. This shares SELinux policy and kernel mechanisms with the existing policy signals and is not an independent root indicator.
- Result states: denied (EACCES), not denied, TIOCSTI succeeded, unavailable, inconclusive.
- Interpretation: only a non-EACCES errno or a successful ioctl in an ordinary app domain while the resolved mode is enforcing or unknown raises Danger; permissive/disabled outcomes stay informational because the mode already carries the verdict; denied rows stay clear without claiming a secure device. The probe does not identify a root tool or prove policy tampering by itself.

### Isolated app data-dir access boundary

- Observable signal: the return value and errno of `fstatat` on the app's own data directory from an `isolated_app` process, plus the process UID, context, `TracerPid` and, after a successful stat, the raw `/sys/fs/selinux/enforce` state.
- Producing subsystem: the SELinux LSM inode `getattr` check for the isolated app domain on `app_data_file:dir`, and the selinuxfs enforce node.
- Mechanism: AOSP `private/app.te` grants `app_data_file` directory and file access only to `appdomain` minus `isolated_app_all`; `private/isolated_app_all.te` grants only already-open file descriptors and `neverallow isolated_app_all app_data_file_type:file open`. A stock isolated process therefore receives `EACCES` on the directory stat; success with a nonzero enforce value means the loaded policy allowed the access while enforcing. The reference `stat` tests directory `getattr`, not the `open` neverallow itself, so this signal is named as an access observation.
- References: [AOSP private/app.te](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/app.te), [private/isolated_app_all.te](https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/isolated_app_all.te), and kernel/common `security/selinux/selinuxfs.c` enforce node. Discovery only for real-device errno and OEM policy variation, which have not been measured.
- Applicability: API 29+ `isolatedProcess` service with `useAppZygote=false`, UID remainder in 90000..99999, readable `u:r:isolated_app*` (or `isolated_compute_app`) context, and a completed stat. Carrier binding is collected by `capability/selinuxpolicy` before the app_zygote carrier so a package stop cannot hide it.
- Visibility limits: carrier startup failure, timeout, null Binder, non-isolated UID, unexpected domain, `TracerPid` nonzero, `ENOENT`/`ENOTDIR` and other stat errno values stay unavailable or inconclusive rather than clean. If the isolated process cannot read `enforce`, classification falls back to the report's resolved mode and stays inconclusive when that mode is unknown. OEM policies, work profiles and kernel differences are not certified. The signal shares SELinux policy mechanisms with the existing oracles and is not an independent root indicator.
- Result states: denied (EACCES), access allowed while enforcing, access allowed (permissive), unsupported, unavailable, inconclusive.
- Interpretation: only a successful stat in a verified isolated domain while SELinux is enforcing (or an unreadable enforce node with the report mode enforcing) raises Danger; permissive success is attributed to the mode; denied rows stay clear without proving stock policy; none of the states identify a specific root tool.

## Known gaps

- The policy notes pick their severity by matching the note text; see docs/architecture/follow-ups.md.

### Ordinary detector process domain

NativeTest checker.cpp AntiDebug checks that /proc/self/attr/current starts with u:r:untrusted_app. AOSP system/sepolicy/private/seapp_contexts has target-SDK-specific untrusted_app domains for ordinary installed apps, but also legitimate platform, privileged, isolated and instant-app domains. Apply the original prefix predicate to the standalone ordinary detector APK; do not impose it on arbitrary SDK hosts. Unexpected ordinary-app domains are strong diagnostic anomalies independent of the observed enforcing mode, not proof of a particular root framework. Failed context reads remain unavailable, and a labelled context alone does not prove enforcement.


### Controlled Netlink socket context recognition

- Signal: three App Zygote rounds of `security.selinux` setxattr on fresh, unbound `NETLINK_SELINUX` sockets, testing the existing privileged-context candidate list plus KernelPatch (`kp`), including KSU, Magisk and their file labels. Before and after each round, malformed/absent controls must return EINVAL and a stock app_zygote label must return EACCES. Only stable candidate EACCES with passing controls establishes recognized policy labels. KSU (`ksu`, `ksu_file`), Magisk (`magisk`, `magisk_file`) or KernelPatch (`kp`) recognition raises Danger for root-framework policy; other labels alone retain Warning. This does not assert that the current application holds root privileges.
- Mechanism: ACK's [`selinux_inode_setxattr`](https://android.googlesource.com/kernel/common/+/e65d894191a4f781c98ca3fe40d147d058483419/security/selinux/hooks.c) checks RELABELFROM before context conversion, then RELABELTO. EACCES alone cannot establish recognition. This shares policy-symbol evidence with other context oracles and must not count as an independent confirmation of root.
- Gates: API >=29 App Zygote, application UID, enforcing mode, unchanged full carrier identity and complete interleaved controls. Unsupported, permission-limited, incomplete, unstable or unexpected-success results never produce a finding. Each owned socket is closed; no process credentials, persistent files or network traffic are changed.
- Limitation: effective [KernelSU #3996](https://github.com/tiann/KernelSU/pull/3996) original-policy validation can hide these labels. Negative results cannot exclude hidden policy. Framework hooks and OEM differences limit visibility; controls must pass on each run.
- Validation: a rootless test APK using the production collector reproduced the KSU/invalid-label distinction on Android 17 / ACK-derived 6.12.69 / arm64. Other devices are not certified. Unit tests cover control refusal, missing/duplicate/changing records, carrier identity, payload round trips and per-label severity, summary and presentation.
