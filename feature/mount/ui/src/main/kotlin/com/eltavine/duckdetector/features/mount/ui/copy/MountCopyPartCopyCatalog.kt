package com.eltavine.duckdetector.features.mount.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.mount.presentation.copy.MountCopyKey
import com.eltavine.duckdetector.features.mount.ui.R

/** Android bindings for the structured copy fragments owned by the mount feature. */
internal fun mountCopyPartEntry(key: MountCopyKey): CopyEntry = when (key) {
    MountCopyKey.FINDING_DETAIL_PRELOAD_JOIN -> CopyEntry.Text(R.string.mount_card_finding_detail_preload_join)
    MountCopyKey.FINDING_DETAIL_RUNTIME_PART -> CopyEntry.Text(R.string.mount_card_finding_detail_runtime_part)
    MountCopyKey.PART_MOUNT_SOURCE_DMVERITY -> CopyEntry.Text(R.string.mount_card_part_mount_source_dmverity)
    MountCopyKey.PART_SYSTEM_RW_MOUNT_OPTIONS -> CopyEntry.Text(R.string.mount_card_part_system_rw_mount_options)
    MountCopyKey.PART_MOUNT_ID_OBSERVATION -> CopyEntry.Text(R.string.mount_card_part_mount_id_observation)
    MountCopyKey.PART_NATIVE_PEER_GROUP_GAP -> CopyEntry.Text(R.string.mount_card_part_native_peer_group_gap)
    MountCopyKey.PART_NATIVE_MINOR_DEVICE_GAP -> CopyEntry.Text(R.string.mount_card_part_native_minor_device_gap)
    MountCopyKey.PART_NATIVE_MOUNT_ID_BIT4 -> CopyEntry.Text(R.string.mount_card_part_native_mount_id_bit4)
    MountCopyKey.PART_NATIVE_MOUNT_ID_BIT8 -> CopyEntry.Text(R.string.mount_card_part_native_mount_id_bit8)
    MountCopyKey.PART_NATIVE_MOUNT_ID_BIT16 -> CopyEntry.Text(R.string.mount_card_part_native_mount_id_bit16)
    MountCopyKey.PART_STATX_DATA_MOUNT_ID -> CopyEntry.Text(R.string.mount_card_part_statx_data_mount_id)
    MountCopyKey.PART_STATX_MOUNT_ID_OBSERVATION -> CopyEntry.Text(R.string.mount_card_part_statx_mount_id_observation)
    MountCopyKey.PART_ANON_COMPLETE_CAPTURE -> CopyEntry.Text(R.string.mount_card_part_anon_complete_capture)
    MountCopyKey.PART_ANON_NO_FLOOR -> CopyEntry.Text(R.string.mount_card_part_anon_no_floor)
    MountCopyKey.PART_ANON_NO_CEILING -> CopyEntry.Text(R.string.mount_card_part_anon_no_ceiling)
    MountCopyKey.PART_ANON_EXTERNAL_STORAGE_UNAVAILABLE -> CopyEntry.Text(R.string.mount_card_part_anon_external_storage_unavailable)
    MountCopyKey.PART_ANON_ANCHOR_ORDER -> CopyEntry.Text(R.string.mount_card_part_anon_anchor_order)
    MountCopyKey.PART_ANON_WINDOW -> CopyEntry.Text(R.string.mount_card_part_anon_window)
    MountCopyKey.PART_ANON_APP_BOUNDARY -> CopyEntry.Text(R.string.mount_card_part_anon_app_boundary)
    MountCopyKey.PART_ANON_TOO_FEW -> CopyEntry.Text(R.string.mount_card_part_anon_too_few)
    MountCopyKey.PART_ANON_GAP -> CopyEntry.Text(R.string.mount_card_part_anon_gap)
    MountCopyKey.PART_ANON_GAP_RUNS -> CopyEntry.Text(R.string.mount_card_part_anon_gap_runs)
    MountCopyKey.PART_ANON_ONLY_FIRST_EIGHT -> CopyEntry.Text(R.string.mount_card_part_anon_only_first_eight)
    MountCopyKey.PART_ANON_OVERLAY_RECORDS -> CopyEntry.Text(R.string.mount_card_part_anon_overlay_records)
    MountCopyKey.PART_ANON_LIMITS -> CopyEntry.Text(R.string.mount_card_part_anon_limits)
    MountCopyKey.PART_PRELOAD_SOURCE -> CopyEntry.Text(R.string.mount_card_part_preload_source)
    MountCopyKey.PART_PRELOAD_STALE_CONTEXT -> CopyEntry.Text(R.string.mount_card_part_preload_stale_context)
    MountCopyKey.PART_PRELOAD_RESIDUE_MNT_STRINGS_MOUNT ->
        CopyEntry.Text(R.string.mount_card_part_preload_residue_mnt_strings_mount)
    MountCopyKey.PART_PRELOAD_LIVE_MOUNT_MESSAGE -> CopyEntry.Text(R.string.mount_card_part_preload_live_mount_message)
    MountCopyKey.PART_PRELOAD_LIVE_MOUNT_CONTEXT -> CopyEntry.Text(R.string.mount_card_part_preload_live_mount_context)
    MountCopyKey.PART_PRELOAD_FUTILE_HIDE_NS_MTIME -> CopyEntry.Text(R.string.mount_card_part_preload_futile_hide_ns_mtime)
    MountCopyKey.PART_PRELOAD_FUTILE_HIDE_MOUNTINFO_MTIME ->
        CopyEntry.Text(R.string.mount_card_part_preload_futile_hide_mountinfo_mtime)
    MountCopyKey.PART_PRELOAD_MOUNT_ID_NOTE -> CopyEntry.Text(R.string.mount_card_part_preload_mount_id_note)
    MountCopyKey.PART_PRELOAD_MINOR_DEV_GAP_EXPECTED ->
        CopyEntry.Text(R.string.mount_card_part_preload_minor_dev_gap_expected)
    MountCopyKey.PART_PRELOAD_MINOR_DEV_GAP_TMPFS -> CopyEntry.Text(R.string.mount_card_part_preload_minor_dev_gap_tmpfs)
    MountCopyKey.PART_PRELOAD_PEER_GROUP_GAP -> CopyEntry.Text(R.string.mount_card_part_preload_peer_group_gap)
    MountCopyKey.PART_PRELOAD_MOUNT_ID_BIT4 -> CopyEntry.Text(R.string.mount_card_part_preload_mount_id_bit4)
    MountCopyKey.PART_PRELOAD_MOUNT_ID_BIT8 -> CopyEntry.Text(R.string.mount_card_part_preload_mount_id_bit8)
    MountCopyKey.PART_PRELOAD_MOUNT_ID_BIT16 -> CopyEntry.Text(R.string.mount_card_part_preload_mount_id_bit16)
    else -> error("Not a mount copy part key: $key")
}
