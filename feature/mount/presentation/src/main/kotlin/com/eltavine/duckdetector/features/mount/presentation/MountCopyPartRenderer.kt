package com.eltavine.duckdetector.features.mount.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.mount.domain.MountCopyJoin
import com.eltavine.duckdetector.features.mount.domain.MountCopyPart
import com.eltavine.duckdetector.features.mount.domain.MountCopyPartKind
import com.eltavine.duckdetector.features.mount.domain.MountCopyWrapKind
import com.eltavine.duckdetector.features.mount.presentation.copy.MountCopyKey

/** Renders structured copy fragments while leaving raw producer arguments untouched. */
internal object MountCopyPartRenderer {
    fun render(part: MountCopyPart): UiText = when (part) {
        is MountCopyPart.Fixed -> msg(
            key(part.kind),
            *part.args.map { TextArg.Literal(it) }.toTypedArray(),
        )
        is MountCopyPart.Raw -> UiText.Literal(part.text)
        is MountCopyPart.Join -> join(part)
        is MountCopyPart.Wrap -> wrap(part)
    }

    private fun join(part: MountCopyPart.Join): UiText {
        val rendered = part.parts.map(::render)
        if (rendered.isEmpty()) return UiText.Literal("")
        val key = when (part.join) {
            MountCopyJoin.SENTENCE -> MountCopyKey.FINDING_DETAIL_PART_JOIN
            MountCopyJoin.PIPE -> MountCopyKey.FINDING_DETAIL_PRELOAD_JOIN
        }
        return rendered.reduce { acc, item ->
            msg(key, TextArg.Nested(acc), TextArg.Nested(item))
        }
    }

    private fun wrap(part: MountCopyPart.Wrap): UiText {
        val body = TextArg.Nested(render(part.body))
        return when (part.kind) {
            MountCopyWrapKind.STARTUP_PRELOAD ->
                msg(MountCopyKey.FINDING_DETAIL_MERGED_STARTUP_ONLY, body)
            MountCopyWrapKind.RUNTIME_MOUNTINFO ->
                msg(MountCopyKey.FINDING_DETAIL_RUNTIME_PART, body)
        }
    }

    private fun key(kind: MountCopyPartKind): MountCopyKey = when (kind) {
        MountCopyPartKind.MOUNT_SOURCE_DMVERITY -> MountCopyKey.PART_MOUNT_SOURCE_DMVERITY
        MountCopyPartKind.SYSTEM_RW_MOUNT_OPTIONS -> MountCopyKey.PART_SYSTEM_RW_MOUNT_OPTIONS
        MountCopyPartKind.MOUNT_ID_OBSERVATION -> MountCopyKey.PART_MOUNT_ID_OBSERVATION
        MountCopyPartKind.NATIVE_PEER_GROUP_GAP -> MountCopyKey.PART_NATIVE_PEER_GROUP_GAP
        MountCopyPartKind.NATIVE_MINOR_DEVICE_GAP -> MountCopyKey.PART_NATIVE_MINOR_DEVICE_GAP
        MountCopyPartKind.NATIVE_MOUNT_ID_BIT4 -> MountCopyKey.PART_NATIVE_MOUNT_ID_BIT4
        MountCopyPartKind.NATIVE_MOUNT_ID_BIT8 -> MountCopyKey.PART_NATIVE_MOUNT_ID_BIT8
        MountCopyPartKind.NATIVE_MOUNT_ID_BIT16 -> MountCopyKey.PART_NATIVE_MOUNT_ID_BIT16
        MountCopyPartKind.STATX_DATA_MOUNT_ID -> MountCopyKey.PART_STATX_DATA_MOUNT_ID
        MountCopyPartKind.STATX_MOUNT_ID_OBSERVATION -> MountCopyKey.PART_STATX_MOUNT_ID_OBSERVATION
        MountCopyPartKind.ANON_COMPLETE_CAPTURE -> MountCopyKey.PART_ANON_COMPLETE_CAPTURE
        MountCopyPartKind.ANON_NO_FLOOR -> MountCopyKey.PART_ANON_NO_FLOOR
        MountCopyPartKind.ANON_NO_CEILING -> MountCopyKey.PART_ANON_NO_CEILING
        MountCopyPartKind.ANON_EXTERNAL_STORAGE_UNAVAILABLE ->
            MountCopyKey.PART_ANON_EXTERNAL_STORAGE_UNAVAILABLE
        MountCopyPartKind.ANON_ANCHOR_ORDER -> MountCopyKey.PART_ANON_ANCHOR_ORDER
        MountCopyPartKind.ANON_WINDOW -> MountCopyKey.PART_ANON_WINDOW
        MountCopyPartKind.ANON_APP_BOUNDARY -> MountCopyKey.PART_ANON_APP_BOUNDARY
        MountCopyPartKind.ANON_TOO_FEW -> MountCopyKey.PART_ANON_TOO_FEW
        MountCopyPartKind.ANON_GAP -> MountCopyKey.PART_ANON_GAP
        MountCopyPartKind.ANON_GAP_RUNS -> MountCopyKey.PART_ANON_GAP_RUNS
        MountCopyPartKind.ANON_ONLY_FIRST_EIGHT -> MountCopyKey.PART_ANON_ONLY_FIRST_EIGHT
        MountCopyPartKind.ANON_OVERLAY_RECORDS -> MountCopyKey.PART_ANON_OVERLAY_RECORDS
        MountCopyPartKind.ANON_LIMITS -> MountCopyKey.PART_ANON_LIMITS
        MountCopyPartKind.PRELOAD_SOURCE -> MountCopyKey.PART_PRELOAD_SOURCE
        MountCopyPartKind.PRELOAD_STALE_CONTEXT -> MountCopyKey.PART_PRELOAD_STALE_CONTEXT
        MountCopyPartKind.PRELOAD_RESIDUE_MNT_STRINGS_MOUNT ->
            MountCopyKey.PART_PRELOAD_RESIDUE_MNT_STRINGS_MOUNT
        MountCopyPartKind.PRELOAD_LIVE_MOUNT_MESSAGE -> MountCopyKey.PART_PRELOAD_LIVE_MOUNT_MESSAGE
        MountCopyPartKind.PRELOAD_LIVE_MOUNT_CONTEXT -> MountCopyKey.PART_PRELOAD_LIVE_MOUNT_CONTEXT
        MountCopyPartKind.PRELOAD_FUTILE_HIDE_NS_MTIME ->
            MountCopyKey.PART_PRELOAD_FUTILE_HIDE_NS_MTIME
        MountCopyPartKind.PRELOAD_FUTILE_HIDE_MOUNTINFO_MTIME ->
            MountCopyKey.PART_PRELOAD_FUTILE_HIDE_MOUNTINFO_MTIME
        MountCopyPartKind.PRELOAD_MOUNT_ID_NOTE -> MountCopyKey.PART_PRELOAD_MOUNT_ID_NOTE
        MountCopyPartKind.PRELOAD_MINOR_DEV_GAP_EXPECTED ->
            MountCopyKey.PART_PRELOAD_MINOR_DEV_GAP_EXPECTED
        MountCopyPartKind.PRELOAD_MINOR_DEV_GAP_TMPFS ->
            MountCopyKey.PART_PRELOAD_MINOR_DEV_GAP_TMPFS
        MountCopyPartKind.PRELOAD_PEER_GROUP_GAP -> MountCopyKey.PART_PRELOAD_PEER_GROUP_GAP
        MountCopyPartKind.PRELOAD_MOUNT_ID_BIT4 -> MountCopyKey.PART_PRELOAD_MOUNT_ID_BIT4
        MountCopyPartKind.PRELOAD_MOUNT_ID_BIT8 -> MountCopyKey.PART_PRELOAD_MOUNT_ID_BIT8
        MountCopyPartKind.PRELOAD_MOUNT_ID_BIT16 -> MountCopyKey.PART_PRELOAD_MOUNT_ID_BIT16
    }

    private fun msg(key: MountCopyKey, vararg args: TextArg): UiText =
        UiText.Message(key, args.toList())
}
