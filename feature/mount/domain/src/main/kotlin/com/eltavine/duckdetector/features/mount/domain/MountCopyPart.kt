package com.eltavine.duckdetector.features.mount.domain

/**
 * A structured, feature-owned copy fragment attached to a finding.
 *
 * Producers persist raw evidence and canonical English. Fixed diagnostic prose is emitted as
 * [Fixed] parts so the mount card can localize it without touching that canonical report text.
 * The enum names are also the wire codes used by the native mount probes.
 */
enum class MountCopyPartKind {
    MOUNT_SOURCE_DMVERITY,
    SYSTEM_RW_MOUNT_OPTIONS,
    MOUNT_ID_OBSERVATION,
    NATIVE_PEER_GROUP_GAP,
    NATIVE_MINOR_DEVICE_GAP,
    NATIVE_MOUNT_ID_BIT4,
    NATIVE_MOUNT_ID_BIT8,
    NATIVE_MOUNT_ID_BIT16,
    STATX_DATA_MOUNT_ID,
    STATX_MOUNT_ID_OBSERVATION,
    ANON_COMPLETE_CAPTURE,
    ANON_NO_FLOOR,
    ANON_NO_CEILING,
    ANON_EXTERNAL_STORAGE_UNAVAILABLE,
    ANON_ANCHOR_ORDER,
    ANON_WINDOW,
    ANON_APP_BOUNDARY,
    ANON_TOO_FEW,
    ANON_GAP,
    ANON_GAP_RUNS,
    ANON_ONLY_FIRST_EIGHT,
    ANON_OVERLAY_RECORDS,
    ANON_LIMITS,
    PRELOAD_SOURCE,
    PRELOAD_STALE_CONTEXT,
    PRELOAD_RESIDUE_MNT_STRINGS_MOUNT,
    PRELOAD_LIVE_MOUNT_MESSAGE,
    PRELOAD_LIVE_MOUNT_CONTEXT,
    PRELOAD_FUTILE_HIDE_NS_MTIME,
    PRELOAD_FUTILE_HIDE_MOUNTINFO_MTIME,
    PRELOAD_MOUNT_ID_NOTE,
    PRELOAD_MINOR_DEV_GAP_EXPECTED,
    PRELOAD_MINOR_DEV_GAP_TMPFS,
    PRELOAD_PEER_GROUP_GAP,
    PRELOAD_MOUNT_ID_BIT4,
    PRELOAD_MOUNT_ID_BIT8,
    PRELOAD_MOUNT_ID_BIT16,
    ;

    companion object {
        fun fromCode(code: String): MountCopyPartKind? = entries.firstOrNull { it.name == code }
    }
}

enum class MountCopyJoin { SENTENCE, PIPE }

enum class MountCopyWrapKind { STARTUP_PRELOAD, RUNTIME_MOUNTINFO }

sealed interface MountCopyPart {
    data class Fixed(
        val kind: MountCopyPartKind,
        val args: List<String> = emptyList(),
    ) : MountCopyPart

    data class Raw(val text: String) : MountCopyPart

    data class Join(
        val join: MountCopyJoin,
        val parts: List<MountCopyPart>,
    ) : MountCopyPart

    data class Wrap(
        val kind: MountCopyWrapKind,
        val body: MountCopyPart,
    ) : MountCopyPart
}
