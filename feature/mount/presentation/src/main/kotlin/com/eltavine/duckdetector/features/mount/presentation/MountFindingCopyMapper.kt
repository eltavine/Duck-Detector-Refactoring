package com.eltavine.duckdetector.features.mount.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.mount.domain.MountFinding
import com.eltavine.duckdetector.features.mount.domain.MountFindingDetailKind
import com.eltavine.duckdetector.features.mount.domain.MountFindingKind
import com.eltavine.duckdetector.features.mount.domain.MountFindingValueKind
import com.eltavine.duckdetector.features.mount.domain.MountFailureKind
import com.eltavine.duckdetector.features.mount.domain.MountNamespaceCoverageReason
import com.eltavine.duckdetector.features.mount.domain.MountReport
import com.eltavine.duckdetector.features.mount.domain.MountZygoteNextNamespaceAssessment
import com.eltavine.duckdetector.features.mount.presentation.copy.MountCopyKey

/** Maps producer-owned mount finding semantics to localized copy; raw facts stay literals. */
internal class MountFindingCopyMapper {
    fun label(kind: MountFindingKind): UiText = msg(when (kind) {
        MountFindingKind.BUSYBOX_BINARY -> MountCopyKey.FINDING_BUSYBOX_BINARY
        MountFindingKind.DATA_ADB_ACCESS -> MountCopyKey.FINDING_DATA_ADB_ACCESS
        MountFindingKind.MAGISK_DATA_DIRECTORY -> MountCopyKey.FINDING_MAGISK_DATA_DIRECTORY
        MountFindingKind.MAGISK_DATABASE -> MountCopyKey.FINDING_MAGISK_DATABASE
        MountFindingKind.KERNELSU_DATA_DIRECTORY -> MountCopyKey.FINDING_KERNELSU_DATA_DIRECTORY
        MountFindingKind.KERNELSU_DAEMON -> MountCopyKey.FINDING_KERNELSU_DAEMON
        MountFindingKind.APATCH_DATA_DIRECTORY -> MountCopyKey.FINDING_APATCH_DATA_DIRECTORY
        MountFindingKind.APATCH_DAEMON -> MountCopyKey.FINDING_APATCH_DAEMON
        MountFindingKind.ROOT_MODULES_DIRECTORY -> MountCopyKey.FINDING_ROOT_MODULES_DIRECTORY
        MountFindingKind.ROOT_SERVICE_SCRIPTS -> MountCopyKey.FINDING_ROOT_SERVICE_SCRIPTS
        MountFindingKind.POST_FS_DATA_SCRIPTS -> MountCopyKey.FINDING_POST_FS_DATA_SCRIPTS
        MountFindingKind.ADB_DEBUG_PROP -> MountCopyKey.FINDING_ADB_DEBUG_PROP
        MountFindingKind.USERDEBUG_SEPOLICY -> MountCopyKey.FINDING_USERDEBUG_SEPOLICY
        MountFindingKind.FORCE_DEBUGGABLE -> MountCopyKey.FINDING_FORCE_DEBUGGABLE
        MountFindingKind.FORCE_ADB -> MountCopyKey.FINDING_FORCE_ADB
        MountFindingKind.META_HYBRID_DEVICE -> MountCopyKey.FINDING_META_HYBRID_DEVICE
        MountFindingKind.META_HYBRID_PATCH_PATH -> MountCopyKey.FINDING_META_HYBRID_PATCH_PATH
        MountFindingKind.MAGIC_MOUNT_WORKDIR -> MountCopyKey.FINDING_MAGIC_MOUNT_WORKDIR
        MountFindingKind.ROOT_CORE_MODULES -> MountCopyKey.FINDING_ROOT_CORE_MODULES
        MountFindingKind.ZYGISK_LIBRARY -> MountCopyKey.FINDING_ZYGISK_LIBRARY
        MountFindingKind.RIRU_LIBRARY -> MountCopyKey.FINDING_RIRU_LIBRARY
        MountFindingKind.RIRU_MODULE_LIBRARY -> MountCopyKey.FINDING_RIRU_MODULE_LIBRARY
        MountFindingKind.MAGISK_HIDDEN_MEMORY_PATH -> MountCopyKey.FINDING_MAGISK_HIDDEN_MEMORY_PATH
        MountFindingKind.MAGISK_SBIN_MEMORY_PATH -> MountCopyKey.FINDING_MAGISK_SBIN_MEMORY_PATH
        MountFindingKind.NAMESPACE_DIFFERENT -> MountCopyKey.FINDING_NAMESPACE_DIFFERENT
        MountFindingKind.NAMESPACE_MATCHES -> MountCopyKey.FINDING_NAMESPACE_MATCHES
        MountFindingKind.SYSTEM_FILESYSTEM_OVERLAY -> MountCopyKey.FINDING_SYSTEM_FILESYSTEM_OVERLAY
        MountFindingKind.SYSTEM_TMPFS -> MountCopyKey.FINDING_SYSTEM_TMPFS
        MountFindingKind.TMPFS_MOUNT_SYSTEM_FILESYSTEMS -> MountCopyKey.FINDING_TMPFS_MOUNT_SYSTEM_FILESYSTEMS
        MountFindingKind.TMPFS_MOUNT_MOUNTS -> MountCopyKey.FINDING_TMPFS_MOUNT_MOUNTS
        MountFindingKind.MOUNT_CONSISTENCY_READLINK -> MountCopyKey.FINDING_MOUNT_CONSISTENCY_READLINK
        MountFindingKind.MOUNT_CONSISTENCY_COMPARE -> MountCopyKey.FINDING_MOUNT_CONSISTENCY_COMPARE
        MountFindingKind.MOUNT_CONSISTENCY_MISMATCH -> MountCopyKey.FINDING_MOUNT_CONSISTENCY_MISMATCH
        MountFindingKind.MOUNT_CONSISTENCY_PARTIAL -> MountCopyKey.FINDING_MOUNT_CONSISTENCY_PARTIAL
        MountFindingKind.MOUNT_CONSISTENCY_OVERLAY -> MountCopyKey.FINDING_MOUNT_CONSISTENCY_OVERLAY
        MountFindingKind.DEBUG_RAMDISK_DEVICE -> MountCopyKey.FINDING_DEBUG_RAMDISK_DEVICE
        MountFindingKind.MAGISK_MOUNTS -> MountCopyKey.FINDING_MAGISK_MOUNTS
        MountFindingKind.ROOT_MOUNT_ARTIFACT_MOUNTS -> MountCopyKey.FINDING_ROOT_MOUNT_ARTIFACT_MOUNTS
        MountFindingKind.SYSTEM_RW -> MountCopyKey.FINDING_SYSTEM_RW
        MountFindingKind.OVERLAY_MOUNT -> MountCopyKey.FINDING_OVERLAY_MOUNT
        MountFindingKind.LOOP_DEVICE_MOUNT -> MountCopyKey.FINDING_LOOP_DEVICE_MOUNT
        MountFindingKind.MOUNT_SOURCE -> MountCopyKey.FINDING_MOUNT_SOURCE
        MountFindingKind.ROOT_MANAGER_MOUNT_SOURCE -> MountCopyKey.FINDING_ROOT_MANAGER_MOUNT_SOURCE
        MountFindingKind.MAGIC_MOUNT_SOURCE -> MountCopyKey.FINDING_MAGIC_MOUNT_SOURCE
        MountFindingKind.TMPFS_MOUNT_TMPFS -> MountCopyKey.FINDING_TMPFS_MOUNT_TMPFS
        MountFindingKind.ROOT_MOUNT_ARTIFACT_MOUNTINFO -> MountCopyKey.FINDING_ROOT_MOUNT_ARTIFACT_MOUNTINFO
        MountFindingKind.MOUNT_ROOT_SUBSET -> MountCopyKey.FINDING_MOUNT_ROOT_SUBSET
        MountFindingKind.SELINUX_MOUNT_CONTEXT -> MountCopyKey.FINDING_SELINUX_MOUNT_CONTEXT
        MountFindingKind.ROOT_MOUNT_PROPAGATION_PRIVATE -> MountCopyKey.FINDING_ROOT_MOUNT_PROPAGATION_PRIVATE
        MountFindingKind.ROOT_MOUNT_PROPAGATION_MARKERS -> MountCopyKey.FINDING_ROOT_MOUNT_PROPAGATION_MARKERS
        MountFindingKind.MOUNT_ID_OBSERVED -> MountCopyKey.FINDING_MOUNT_ID_OBSERVED
        MountFindingKind.NATIVE_PEER_GROUP_GAP -> MountCopyKey.FINDING_NATIVE_PEER_GROUP_GAP
        MountFindingKind.NATIVE_MINOR_DEVICE_GAP -> MountCopyKey.FINDING_NATIVE_MINOR_DEVICE_GAP
        MountFindingKind.MOUNT_ID_ORIGINAL_BIT -> MountCopyKey.FINDING_MOUNT_ID_ORIGINAL_BIT
        MountFindingKind.MOUNT_ID_COVERAGE_UNAVAILABLE -> MountCopyKey.FINDING_MOUNT_ID_COVERAGE_UNAVAILABLE
        MountFindingKind.STATX_DATA_MOUNT_ID -> MountCopyKey.FINDING_STATX_DATA_MOUNT_ID
        MountFindingKind.STATX_MOUNT_ROOT -> MountCopyKey.FINDING_STATX_MOUNT_ROOT
        MountFindingKind.STATX_MOUNT_ID_OBSERVATION -> MountCopyKey.FINDING_STATX_MOUNT_ID_OBSERVATION
        MountFindingKind.STATX_MOUNT_ID_DIFFERS -> MountCopyKey.FINDING_STATX_MOUNT_ID_DIFFERS
        MountFindingKind.ANONYMOUS_DEVICE_MINORS -> MountCopyKey.FINDING_ANONYMOUS_DEVICE_MINORS
        MountFindingKind.ANONYMOUS_DEVICE_MINORS_FALLBACK -> MountCopyKey.FINDING_ANONYMOUS_DEVICE_MINORS_FALLBACK
        MountFindingKind.INIT_NAMESPACE_ACCESS -> MountCopyKey.FINDING_INIT_NAMESPACE_ACCESS
        MountFindingKind.PERMISSION_COVERAGE -> MountCopyKey.FINDING_PERMISSION_COVERAGE
        MountFindingKind.OVERLAYFS_KERNEL_SUPPORT -> MountCopyKey.FINDING_OVERLAYFS_KERNEL_SUPPORT
        MountFindingKind.ZYGOTE_NAMESPACE_OBSERVATION -> MountCopyKey.FINDING_ZYGOTE_NAMESPACE_OBSERVATION
        MountFindingKind.ZYGOTE_ROOT_MOUNT_EXPOSURE -> MountCopyKey.FINDING_ZYGOTE_ROOT_MOUNT_EXPOSURE
        MountFindingKind.PRELOAD_MNT_STRINGS_STATUS -> MountCopyKey.FINDING_PRELOAD_MNT_STRINGS_STATUS
        MountFindingKind.PRELOAD_MNT_STRINGS_RESIDUE_FIXED -> MountCopyKey.FINDING_PRELOAD_MNT_STRINGS_RESIDUE_FIXED
        MountFindingKind.PRELOAD_MNT_STRINGS_RESIDUE_RAW -> MountCopyKey.FINDING_PRELOAD_MNT_STRINGS_RESIDUE_RAW
        MountFindingKind.PRELOAD_LIVE_MOUNT_FIXED -> MountCopyKey.FINDING_PRELOAD_LIVE_MOUNT_FIXED
        MountFindingKind.PRELOAD_LIVE_MOUNT_RAW -> MountCopyKey.FINDING_PRELOAD_LIVE_MOUNT_RAW
        MountFindingKind.PRELOAD_FUTILE_HIDE -> MountCopyKey.FINDING_PRELOAD_FUTILE_HIDE
        MountFindingKind.PRELOAD_MOUNT_ID -> MountCopyKey.FINDING_PRELOAD_MOUNT_ID
        MountFindingKind.PRELOAD_MINOR_DEV_GAP -> MountCopyKey.FINDING_PRELOAD_MINOR_DEV_GAP
        MountFindingKind.PRELOAD_PEER_GROUP_GAP -> MountCopyKey.FINDING_PRELOAD_PEER_GROUP_GAP
        MountFindingKind.MERGED_MOUNT_ID_STARTUP_RUNTIME -> MountCopyKey.FINDING_MERGED_MOUNT_ID_STARTUP_RUNTIME
        MountFindingKind.MERGED_MOUNT_ID_MULTIPLE -> MountCopyKey.FINDING_MERGED_MOUNT_ID_MULTIPLE
        MountFindingKind.MERGED_MOUNT_ID_DETECTED -> MountCopyKey.FINDING_MERGED_MOUNT_ID_DETECTED
        MountFindingKind.SHELL_TMP_DEDICATED_MOUNT_FS -> MountCopyKey.FINDING_SHELL_TMP_DEDICATED_MOUNT_FS
        MountFindingKind.SHELL_TMP_DEDICATED_MOUNT_DETECTED -> MountCopyKey.FINDING_SHELL_TMP_DEDICATED_MOUNT_DETECTED
        MountFindingKind.SHELL_TMP_VIEW_MISSING -> MountCopyKey.FINDING_SHELL_TMP_VIEW_MISSING
        MountFindingKind.SHELL_TMP_VIEW_DENIED -> MountCopyKey.FINDING_SHELL_TMP_VIEW_DENIED
        MountFindingKind.SHELL_TMP_VIEW_ERROR -> MountCopyKey.FINDING_SHELL_TMP_VIEW_ERROR
        MountFindingKind.SHELL_TMP_VIEW_ACCESSIBLE -> MountCopyKey.FINDING_SHELL_TMP_VIEW_ACCESSIBLE
        MountFindingKind.SHELL_TMP_API_MISMATCH_ACCESSIBLE -> MountCopyKey.FINDING_SHELL_TMP_API_MISMATCH_ACCESSIBLE
        MountFindingKind.SHELL_TMP_API_MISMATCH_MISSING -> MountCopyKey.FINDING_SHELL_TMP_API_MISMATCH_MISSING
        MountFindingKind.SHELL_TMP_API_MISMATCH_DENIED -> MountCopyKey.FINDING_SHELL_TMP_API_MISMATCH_DENIED
        MountFindingKind.SHELL_TMP_API_MISMATCH_ERROR -> MountCopyKey.FINDING_SHELL_TMP_API_MISMATCH_ERROR
    })

    fun value(finding: MountFinding): UiText = when (finding.valueKind) {
        null -> UiText.Literal(finding.value)
        MountFindingValueKind.UNAVAILABLE -> msg(MountCopyKey.VALUE_UNAVAILABLE)
        MountFindingValueKind.UNSUPPORTED -> msg(MountCopyKey.VALUE_UNSUPPORTED)
        MountFindingValueKind.INCONCLUSIVE -> msg(MountCopyKey.VALUE_INCONCLUSIVE)
        MountFindingValueKind.PARTIAL -> msg(MountCopyKey.VALUE_PARTIAL)
        MountFindingValueKind.GAPS_OBSERVED -> msg(MountCopyKey.VALUE_GAPS_OBSERVED)
        MountFindingValueKind.NO_GAPS_OBSERVED -> msg(MountCopyKey.VALUE_NO_GAPS_OBSERVED)
        MountFindingValueKind.RESTRICTED -> msg(MountCopyKey.VALUE_RESTRICTED)
        MountFindingValueKind.PRESENT -> msg(MountCopyKey.VALUE_PRESENT)
        MountFindingValueKind.COVERAGE_UNVERIFIED -> msg(MountCopyKey.VALUE_COVERAGE_UNVERIFIED)
        MountFindingValueKind.DETECTED -> msg(MountCopyKey.VALUE_DETECTED)
        MountFindingValueKind.VISIBLE_EARLY_MOUNT -> msg(MountCopyKey.VALUE_VISIBLE_EARLY_MOUNT)
        MountFindingValueKind.NEGATIVE_CTIME_DELTA -> msg(MountCopyKey.VALUE_NEGATIVE_CTIME_DELTA)
        MountFindingValueKind.STARTUP_PRELOAD -> msg(MountCopyKey.VALUE_STARTUP_PRELOAD)
        MountFindingValueKind.SEQUENCE_DRIFT -> msg(MountCopyKey.VALUE_SEQUENCE_DRIFT)
        MountFindingValueKind.STARTUP_GAP -> msg(MountCopyKey.VALUE_STARTUP_GAP)
        MountFindingValueKind.STARTUP_AND_RUNTIME -> msg(MountCopyKey.VALUE_STARTUP_AND_RUNTIME)
        MountFindingValueKind.MULTIPLE_OBSERVATIONS -> msg(MountCopyKey.VALUE_MULTIPLE_OBSERVATIONS)
        MountFindingValueKind.MISSING -> msg(MountCopyKey.VALUE_MISSING)
        MountFindingValueKind.DENIED -> msg(MountCopyKey.VALUE_DENIED)
        MountFindingValueKind.API_OBSERVATIONS_DIFFER -> msg(MountCopyKey.VALUE_API_OBSERVATIONS_DIFFER)
        MountFindingValueKind.OBSERVED -> msg(MountCopyKey.VALUE_OBSERVED)
        MountFindingValueKind.OBSERVATION -> msg(MountCopyKey.VALUE_OBSERVATION)
        MountFindingValueKind.MAPPED -> msg(MountCopyKey.VALUE_MAPPED)
        MountFindingValueKind.DIFFERENT_FROM_INIT -> msg(MountCopyKey.VALUE_DIFFERENT_FROM_INIT)
        MountFindingValueKind.MATCHES_INIT -> msg(MountCopyKey.VALUE_MATCHES_INIT)
        MountFindingValueKind.FILESYSTEM_MISMATCH -> msg(MountCopyKey.VALUE_FILESYSTEM_MISMATCH)
        MountFindingValueKind.PARTIAL_COVERAGE -> msg(MountCopyKey.VALUE_PARTIAL_COVERAGE)
        MountFindingValueKind.OVERLAY_VIEW_OBSERVATION -> msg(MountCopyKey.VALUE_OVERLAY_VIEW_OBSERVATION)
        MountFindingValueKind.PRIVATE -> msg(MountCopyKey.VALUE_PRIVATE)
        MountFindingValueKind.MISSING_MASTER_IDS_EXCEED_ALLOWANCE ->
            msg(MountCopyKey.VALUE_MISSING_MASTER_IDS_EXCEED_ALLOWANCE)
        MountFindingValueKind.NATIVETEST_ORIGINAL_BIT -> msg(MountCopyKey.VALUE_NATIVETEST_ORIGINAL_BIT)
        MountFindingValueKind.LITERAL_MOUNT_ID_DIFFERS -> msg(MountCopyKey.VALUE_LITERAL_MOUNT_ID_DIFFERS)
    }

    fun detail(finding: MountFinding): UiText? =
        finding.copyDetail?.let(MountCopyPartRenderer::render) ?: detailFromKind(finding)

    private fun detailFromKind(finding: MountFinding): UiText? = when (finding.detailKind) {
        null -> finding.detail?.let(UiText::Literal)
        MountFindingDetailKind.ANONYMOUS_DEVICE_FALLBACK -> msg(MountCopyKey.FINDING_DETAIL_ANONYMOUS_DEVICE_FALLBACK)
        MountFindingDetailKind.INIT_NAMESPACE_SCOPE -> msg(MountCopyKey.FINDING_DETAIL_INIT_NAMESPACE_SCOPE)
        MountFindingDetailKind.PERMISSION_COVERAGE -> withArgs(finding, MountCopyKey.FINDING_DETAIL_PERMISSION_COVERAGE, 3)
        MountFindingDetailKind.OVERLAYFS_KERNEL_SUPPORT -> msg(MountCopyKey.FINDING_DETAIL_OVERLAYFS_KERNEL_SUPPORT)
        MountFindingDetailKind.ZYGOTE_NAMESPACE_ASSESSMENT ->
            namespaceAssessment(finding.namespaceAssessment, finding.namespaceCoverageReasons)
        MountFindingDetailKind.PRELOAD_MNT_STRINGS_STATUS ->
            withArgs(finding, MountCopyKey.FINDING_DETAIL_PRELOAD_MNT_STRINGS_STATUS, 2)
        MountFindingDetailKind.PRELOAD_MNT_STRINGS_STATUS_PARTITION_ABSENT ->
            withArgs(finding, MountCopyKey.FINDING_DETAIL_PRELOAD_MNT_STRINGS_STATUS_PARTITION_ABSENT, 2)
        MountFindingDetailKind.PRELOAD_LIVE_MOUNT ->
            withArgs(finding, MountCopyKey.FINDING_DETAIL_PRELOAD_LIVE_MOUNT, 4)
        MountFindingDetailKind.PRELOAD_MOUNT_ID -> finding.copyArgs.firstOrNull()?.let {
            msg(MountCopyKey.FINDING_DETAIL_PRELOAD_MOUNT_ID, lit(it))
        } ?: literal(finding)
        MountFindingDetailKind.SHELL_TMP_VIEW ->
            withArgs(finding, MountCopyKey.FINDING_DETAIL_SHELL_TMP_VIEW, 2, TextArg.Nested(stateWord(finding.kind)))
        MountFindingDetailKind.SHELL_TMP_API_MISMATCH_ACCESSIBLE ->
            withArgs(finding, MountCopyKey.FINDING_DETAIL_SHELL_TMP_API_MISMATCH_ACCESSIBLE, 3)
        MountFindingDetailKind.SHELL_TMP_API_MISMATCH_STATE -> {
            val args = finding.copyArgs
            if (args.size < 3) {
                literal(finding)
            } else {
                msg(
                    MountCopyKey.FINDING_DETAIL_SHELL_TMP_API_MISMATCH_STATE,
                    TextArg.Nested(stateWord(finding.kind)),
                    lit(args[0]), lit(args[1]), lit(args[2]),
                )
            }
        }
        MountFindingDetailKind.MERGED_MOUNT_ID_STARTUP_RUNTIME -> mergedStartupRuntime(finding)
        MountFindingDetailKind.MERGED_MOUNT_ID_STARTUP_ONLY -> finding.copyArgs.firstOrNull()?.let {
            mergedStartupOnly(it)
        } ?: literal(finding)
        MountFindingDetailKind.MERGED_MOUNT_ID_MULTIPLE -> runtimeList(finding.copyArgs) ?: literal(finding)
        MountFindingDetailKind.DATA_ADB_ACCESS -> msg(MountCopyKey.FINDING_DETAIL_DATA_ADB_ACCESS)
        MountFindingDetailKind.NAMESPACE_MATCHES -> msg(MountCopyKey.FINDING_DETAIL_NAMESPACE_MATCHES)
        MountFindingDetailKind.MOUNT_CONSISTENCY_READLINK ->
            msg(MountCopyKey.FINDING_DETAIL_MOUNT_CONSISTENCY_READLINK)
        MountFindingDetailKind.MOUNT_CONSISTENCY_COMPARE ->
            msg(MountCopyKey.FINDING_DETAIL_MOUNT_CONSISTENCY_COMPARE)
        MountFindingDetailKind.MOUNT_CONSISTENCY_PARTIAL ->
            msg(MountCopyKey.FINDING_DETAIL_MOUNT_CONSISTENCY_PARTIAL)
        MountFindingDetailKind.MOUNT_CONSISTENCY_OVERLAY ->
            msg(MountCopyKey.FINDING_DETAIL_MOUNT_CONSISTENCY_OVERLAY)
        MountFindingDetailKind.ROOT_MOUNT_PROPAGATION_PRIVATE ->
            msg(MountCopyKey.FINDING_DETAIL_ROOT_MOUNT_PROPAGATION_PRIVATE)
        MountFindingDetailKind.MOUNT_ID_COVERAGE_UNAVAILABLE ->
            msg(MountCopyKey.FINDING_DETAIL_MOUNT_ID_COVERAGE_UNAVAILABLE)
        MountFindingDetailKind.DEBUG_RAMDISK_DEVICE ->
            msg(MountCopyKey.FINDING_DETAIL_DEBUG_RAMDISK_DEVICE)
        MountFindingDetailKind.SYSTEM_FILESYSTEM_OVERLAY ->
            withArgs(finding, MountCopyKey.FINDING_DETAIL_SYSTEM_FILESYSTEM_OVERLAY, 1)
        MountFindingDetailKind.SYSTEM_TMPFS ->
            withArgs(finding, MountCopyKey.FINDING_DETAIL_SYSTEM_TMPFS, 1)
        MountFindingDetailKind.STATX_MOUNT_ROOT ->
            withArgs(finding, MountCopyKey.FINDING_DETAIL_STATX_MOUNT_ROOT, 1)
    }

    fun failureMessage(report: MountReport): UiText? = when (report.failureKind) {
        MountFailureKind.MESSAGE -> report.errorMessage?.let(UiText::Literal)
        MountFailureKind.SCAN_FAILED -> msg(MountCopyKey.FAILURE_SCAN)
        MountFailureKind.SNAPSHOT_FAILED -> msg(MountCopyKey.FAILURE_SNAPSHOT)
        MountFailureKind.SNAPSHOT_UNAVAILABLE -> report.failureDetail?.takeIf { it.isNotBlank() }?.let {
            msg(MountCopyKey.FAILURE_NATIVE_UNAVAILABLE_DETAIL, lit(it))
        } ?: msg(MountCopyKey.FAILURE_NATIVE_UNAVAILABLE)
    }

    fun namespaceAssessment(
        assessment: MountZygoteNextNamespaceAssessment?,
        reasons: List<MountNamespaceCoverageReason>,
    ): UiText = when (assessment) {
        MountZygoteNextNamespaceAssessment.LIKELY_INIT -> msg(MountCopyKey.NAMESPACE_ASSESSMENT_LIKELY_INIT)
        MountZygoteNextNamespaceAssessment.PRIVATE_ANOMALY -> msg(MountCopyKey.NAMESPACE_ASSESSMENT_PRIVATE_ANOMALY)
        MountZygoteNextNamespaceAssessment.INCONSISTENT -> msg(MountCopyKey.NAMESPACE_ASSESSMENT_INCONSISTENT)
        MountZygoteNextNamespaceAssessment.UNVERIFIED -> msg(
            MountCopyKey.NAMESPACE_ASSESSMENT_UNVERIFIED,
            TextArg.Nested(unverifiedReasons(reasons)),
        )
        null -> msg(MountCopyKey.NAMESPACE_ASSESSMENT_NA)
    }

    private fun withArgs(finding: MountFinding, key: MountCopyKey, required: Int, vararg tail: TextArg): UiText {
        val args = finding.copyArgs
        if (args.size < required) return literal(finding) ?: UiText.Literal("")
        return msg(key, *args.take(required).map { lit(it) }.toTypedArray(), *tail)
    }

    private fun literal(finding: MountFinding): UiText? = finding.detail?.let(UiText::Literal)

    private fun stateWord(kind: MountFindingKind?): UiText = msg(when (kind) {
        MountFindingKind.SHELL_TMP_VIEW_MISSING,
        MountFindingKind.SHELL_TMP_API_MISMATCH_MISSING -> MountCopyKey.FINDING_STATE_MISSING
        MountFindingKind.SHELL_TMP_VIEW_DENIED,
        MountFindingKind.SHELL_TMP_API_MISMATCH_DENIED -> MountCopyKey.FINDING_STATE_DENIED
        MountFindingKind.SHELL_TMP_VIEW_ERROR,
        MountFindingKind.SHELL_TMP_API_MISMATCH_ERROR -> MountCopyKey.FINDING_STATE_UNAVAILABLE
        else -> MountCopyKey.FINDING_STATE_ACCESSIBLE
    })

    private fun mergedStartupRuntime(finding: MountFinding): UiText {
        val preload = finding.copyArgs.firstOrNull() ?: return literal(finding) ?: UiText.Literal("")
        val runtime = runtimeList(finding.copyArgs.drop(1)) ?: return literal(finding) ?: UiText.Literal("")
        val startup = mergedStartupOnly(preload)
        return msg(
            MountCopyKey.FINDING_DETAIL_MERGED_STARTUP_RUNTIME,
            TextArg.Nested(startup), TextArg.Nested(runtime),
        )
    }

    private fun mergedStartupOnly(head: String): UiText = msg(
        MountCopyKey.FINDING_DETAIL_MERGED_STARTUP_ONLY,
        TextArg.Nested(msg(MountCopyKey.FINDING_DETAIL_PRELOAD_MOUNT_ID, lit(head))),
    )

    private fun runtimeList(raws: List<String>): UiText? {
        if (raws.isEmpty()) return null
        return raws.map { msg(MountCopyKey.FINDING_DETAIL_RUNTIME_ITEM, lit(it)) }
            .reduce { acc, item ->
                msg(MountCopyKey.FINDING_DETAIL_PART_JOIN, TextArg.Nested(acc), TextArg.Nested(item))
            }
    }

    private fun unverifiedReasons(reasons: List<MountNamespaceCoverageReason>): UiText {
        if (reasons.isEmpty()) return msg(MountCopyKey.NAMESPACE_ASSESSMENT_UNVERIFIED_NONE)
        return reasons.map { msg(reasonKey(it)) }.reduce { acc, item ->
            msg(MountCopyKey.NAMESPACE_REASON_JOIN, TextArg.Nested(acc), TextArg.Nested(item))
        }
    }

    private fun reasonKey(reason: MountNamespaceCoverageReason): MountCopyKey = when (reason) {
        MountNamespaceCoverageReason.ROUTE_NOT_VALIDATED -> MountCopyKey.NAMESPACE_REASON_ROUTE
        MountNamespaceCoverageReason.IDENTITIES_MISSING_OR_EQUAL -> MountCopyKey.NAMESPACE_REASON_IDENTITIES
        MountNamespaceCoverageReason.NATIVE_ROOT_NOT_SHARED_NON_SLAVE -> MountCopyKey.NAMESPACE_REASON_NATIVE_ROOT
        MountNamespaceCoverageReason.CLASSIC_ROOT_NOT_SLAVE_NON_SHARED -> MountCopyKey.NAMESPACE_REASON_CLASSIC_ROOT
        MountNamespaceCoverageReason.RECORD_COUNT_TOO_SMALL -> MountCopyKey.NAMESPACE_REASON_COUNTS
        MountNamespaceCoverageReason.TOO_FEW_COMMON_ANCHORS -> MountCopyKey.NAMESPACE_REASON_ANCHORS
        MountNamespaceCoverageReason.ANCHORS_NOT_OLDER -> MountCopyKey.NAMESPACE_REASON_NOT_OLDER
    }

    private fun msg(key: MountCopyKey, vararg args: TextArg): UiText = UiText.Message(key, args.toList())
    private fun lit(value: String): TextArg = TextArg.Literal(value)
}
