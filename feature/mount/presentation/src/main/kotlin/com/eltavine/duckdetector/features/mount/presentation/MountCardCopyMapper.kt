package com.eltavine.duckdetector.features.mount.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.mount.domain.*
import com.eltavine.duckdetector.features.mount.presentation.copy.MountCopyKey
import com.eltavine.duckdetector.features.mount.presentation.model.*

/** Builds the localized card from typed report facts; raw evidence is never a lookup key. */
class MountCardCopyMapper {
    fun map(report: MountReport): MountCardCopy {
        val preloadOnly = hasOnlyPreloadEvidence(report)
        return MountCardCopy(
            title = msg(MountCopyKey.TITLE),
            subtitle = subtitle(report),
            verdict = verdict(report, preloadOnly),
            summary = summary(report, preloadOnly),
            headerFacts = headerFacts(report),
            procMountViewRows = procRows(report),
            artifactRows = findingRows(report, MountFindingGroup.ARTIFACTS, listOf(
                MountCopyKey.PLACEHOLDER_MAGISK_MOUNTS, MountCopyKey.PLACEHOLDER_ZYGISK_RIRU,
                MountCopyKey.PLACEHOLDER_DATA_ADB, MountCopyKey.PLACEHOLDER_DEBUG_RAMDISK,
            )),
            runtimeRows = findingRows(report, MountFindingGroup.RUNTIME, listOf(
                MountCopyKey.PLACEHOLDER_SYSTEM_RW, MountCopyKey.PLACEHOLDER_OVERLAY_MOUNTS,
                MountCopyKey.PLACEHOLDER_LOOP_DEVICES, MountCopyKey.PLACEHOLDER_DM_VERITY_BYPASS,
            )),
            filesystemRows = findingRows(report, MountFindingGroup.FILESYSTEM, listOf(
                MountCopyKey.PLACEHOLDER_OVERLAYFS_SUPPORT,
                MountCopyKey.PLACEHOLDER_SYSTEM_FILESYSTEM_TYPE, MountCopyKey.PLACEHOLDER_TMPFS_ANOMALY,
            )),
            consistencyRows = findingRows(report, MountFindingGroup.CONSISTENCY, listOf(
                MountCopyKey.PLACEHOLDER_NAMESPACE_ACCESS, MountCopyKey.PLACEHOLDER_SHELL_TMP_VIEW,
                MountCopyKey.PLACEHOLDER_MOUNT_CONSISTENCY, MountCopyKey.PLACEHOLDER_MOUNT_ID_DISCONTINUITY,
                MountCopyKey.PLACEHOLDER_ANONYMOUS_DEVICE_MINORS, MountCopyKey.PLACEHOLDER_BIND_MOUNT_ROOT,
            )),
            impactItems = impacts(report),
            methodRows = methodRows(report),
            scanRows = scanRows(report),
        )
    }

    private fun subtitle(report: MountReport): UiText = when (report.stage) {
        MountStage.LOADING -> msg(MountCopyKey.SUBTITLE_LOADING)
        MountStage.FAILED -> msg(MountCopyKey.SUBTITLE_FAILED)
        MountStage.READY -> UiText.Plural(
            MountCopyKey.SUBTITLE_READY, report.mountEntryCount.toLong(),
            listOf(TextArg.Count(report.mountEntryCount.toLong()), TextArg.Count(report.mountInfoEntryCount.toLong()), TextArg.Count(report.mapLineCount.toLong())),
        )
    }

    private fun verdict(report: MountReport, preloadOnly: Boolean): UiText {
        if (report.stage == MountStage.LOADING) return msg(MountCopyKey.VERDICT_LOADING)
        if (report.dangerSignalCount > 0) return pluralText(
            if (preloadOnly) MountCopyKey.VERDICT_CRITICAL_STARTUP else MountCopyKey.VERDICT_CRITICAL_MOUNT, report.dangerSignalCount)
        if (report.warningSignalCount > 0) return pluralText(
            if (preloadOnly) MountCopyKey.VERDICT_REVIEW_STARTUP else MountCopyKey.VERDICT_REVIEW_MOUNT, report.warningSignalCount)
        if (report.stage == MountStage.FAILED) return msg(MountCopyKey.VERDICT_FAILED_DEFAULT)
        if (report.anonymousDeviceState?.coverageLimited == true) return msg(MountCopyKey.VERDICT_LIMITED)
        return msg(MountCopyKey.VERDICT_CLEAN)
    }

    private fun summary(report: MountReport, preloadOnly: Boolean): UiText {
        val counts = lit("${report.dangerSignalCount + report.warningSignalCount}")
        return when {
            report.stage == MountStage.LOADING -> msg(MountCopyKey.SUMMARY_LOADING)
            report.zygoteNext.leakDetected ->
                msg(MountCopyKey.SUMMARY_PRELOAD_DANGER, lit(zygoteMarkerSummary(report.zygoteNext)))
            report.procMountViewTokenHit ->
                msg(MountCopyKey.SUMMARY_TOKEN, lit(report.procMountViewRootToken?.sequence ?: "root"))
            report.procMountViewDivergent ->
                msg(MountCopyKey.SUMMARY_DIVERGENT, TextArg.Nested(pluralText(MountCopyKey.COUNT_VIEWS, report.procMountViewDistinctCount)))
            report.stage == MountStage.FAILED ->
                report.errorMessage?.let { UiText.Literal(it) } ?: msg(MountCopyKey.SUMMARY_FAILED_DEFAULT)
            preloadOnly && report.dangerFindings.isNotEmpty() -> msg(MountCopyKey.SUMMARY_PRELOAD_DANGER, counts)
            preloadOnly && report.warningFindings.isNotEmpty() -> msg(MountCopyKey.SUMMARY_PRELOAD_WARNING, counts)
            report.dangerFindings.isNotEmpty() -> msg(MountCopyKey.SUMMARY_READY_DANGER)
            report.warningFindings.isNotEmpty() -> msg(MountCopyKey.SUMMARY_READY_WARNING)
            report.anonymousDeviceState?.coverageLimited == true -> msg(MountCopyKey.SUMMARY_READY_LIMITED)
            else -> msg(MountCopyKey.SUMMARY_READY_CLEAN)
        }
    }

    private fun headerFacts(report: MountReport): List<MountHeaderFactCopy> {
        val preloadOnly = hasOnlyPreloadEvidence(report)
        val critical = if (report.stage == MountStage.LOADING) statusInfo() else if (report.dangerSignalCount > 0) DetectorStatus.danger() else DetectorStatus.allClear()
        val review = if (report.stage == MountStage.LOADING) statusInfo() else if (report.warningSignalCount > 0) DetectorStatus.warning() else DetectorStatus.allClear()
        val error = report.stage == MountStage.FAILED
        val criticalValue = when {
            report.stage == MountStage.LOADING -> msg(MountCopyKey.VALUE_PENDING)
            error && report.dangerSignalCount == 0 && report.warningSignalCount == 0 -> msg(MountCopyKey.VALUE_ERROR)
            else -> countText(report.dangerSignalCount)
        }
        val reviewValue = when {
            report.stage == MountStage.LOADING -> msg(MountCopyKey.VALUE_PENDING)
            error && report.dangerSignalCount == 0 && report.warningSignalCount == 0 -> msg(MountCopyKey.VALUE_ERROR)
            else -> countText(report.warningSignalCount)
        }
        val coverageValue = when {
            report.stage == MountStage.LOADING -> msg(MountCopyKey.VALUE_PENDING)
            error && report.dangerSignalCount == 0 && report.warningSignalCount == 0 -> msg(MountCopyKey.VALUE_ERROR)
            report.stage == MountStage.FAILED -> msg(MountCopyKey.VALUE_ERROR)
            report.anonymousDeviceState?.coverageLimited == true -> msg(MountCopyKey.VALUE_PARTIAL)
            else -> pluralText(MountCopyKey.VALUE_PERCENT, coveragePercent(report))
        }
        val coverageStatus = when {
            report.stage == MountStage.LOADING -> statusInfo()
            report.stage == MountStage.FAILED -> statusError()
            report.anonymousDeviceState?.coverageLimited == true -> statusInfo()
            report.permissionDenied == 0 -> DetectorStatus.allClear()
            else -> statusInfo()
        }
        return listOf(
            MountHeaderFactCopy(MountHeaderFact.CRITICAL,
                msg(if (preloadOnly) MountCopyKey.FACT_CRITICAL_STARTUP else MountCopyKey.FACT_CRITICAL_MOUNT), criticalValue, critical),
            MountHeaderFactCopy(MountHeaderFact.REVIEW,
                msg(if (preloadOnly) MountCopyKey.FACT_REVIEW_STARTUP else MountCopyKey.FACT_REVIEW_MOUNT), reviewValue, review),
            MountHeaderFactCopy(MountHeaderFact.COVERAGE, msg(MountCopyKey.FACT_COVERAGE), coverageValue, coverageStatus),
            MountHeaderFactCopy(MountHeaderFact.NATIVE, msg(MountCopyKey.HEADER_NATIVE_ISOLATED),
                when {
                    report.stage == MountStage.LOADING -> msg(MountCopyKey.VALUE_PENDING)
                    report.stage == MountStage.FAILED -> msg(MountCopyKey.VALUE_ERROR)
                    report.nativeAvailable -> msg(MountCopyKey.VALUE_NATIVE_LOADED)
                    else -> msg(MountCopyKey.VALUE_NA)
                },
                if (report.stage == MountStage.READY && report.nativeAvailable) DetectorStatus.allClear() else statusInfo()),
        )
    }

    private fun findingRows(report: MountReport, group: MountFindingGroup, placeholders: List<MountCopyKey>): List<MountDetailRowCopy> {
        if (report.stage != MountStage.READY) {
            val value = msg(if (report.stage == MountStage.LOADING) MountCopyKey.VALUE_PENDING else MountCopyKey.VALUE_ERROR)
            val status = if (report.stage == MountStage.LOADING) statusInfo() else statusError()
            return placeholders.map { MountDetailRowCopy(msg(it), value, status) }
        }
        val findings = report.findings.filter { it.group == group }
        if (findings.isEmpty()) return listOf(
            MountDetailRowCopy(msg(MountCopyKey.VALUE_CLEAN), msg(MountCopyKey.VALUE_CLEAN), DetectorStatus.allClear(), msg(MountCopyKey.SUMMARY_READY_CLEAN)),
        )
        return findings.map { finding ->
            MountDetailRowCopy(
                label = finding.kind?.let { findingLabel(it) } ?: UiText.Literal(finding.label),
                value = UiText.Literal(finding.value),
                status = severityStatus(finding.severity),
                detail = finding.detail?.let(UiText::Literal),
                detailMonospace = finding.detailMonospace,
            )
        }
    }

    private fun findingLabel(kind: MountFindingKind): UiText {
        val key = runCatching { MountCopyKey.valueOf("FINDING_${kind.name}") }.getOrNull()
        return key?.let(::msg) ?: UiText.Literal(kind.name)
    }

    private fun procRows(report: MountReport): List<MountDetailRowCopy> {
        val procValue = when {
            report.stage == MountStage.LOADING -> msg(MountCopyKey.VALUE_PENDING)
            report.procMountViewRootToken == MountRootToken.KSU -> msg(MountCopyKey.VALUE_KSU_MOUNT)
            report.procMountViewRootToken == MountRootToken.MAGISK -> msg(MountCopyKey.VALUE_MAGISK_MOUNT)
            report.procMountViewTokenHit -> msg(MountCopyKey.VALUE_ROOT_MOUNT)
            report.procMountViewDivergent -> pluralText(MountCopyKey.COUNT_VIEWS, report.procMountViewDistinctCount)
            report.procMountViewProbeAvailable -> msg(MountCopyKey.VALUE_CLEAN)
            else -> msg(MountCopyKey.VALUE_UNAVAILABLE)
        }
        val procStatus = when {
            report.stage == MountStage.LOADING -> statusInfo()
            report.procMountViewTokenHit -> DetectorStatus.danger()
            report.procMountViewDivergent -> DetectorStatus.warning()
            report.procMountViewProbeAvailable -> DetectorStatus.allClear()
            else -> statusInfo()
        }
        val detail = when {
            report.procMountViewTokenDetail.isNotBlank() -> UiText.Literal(report.procMountViewTokenDetail)
            report.procMountViewDivergent -> report.procMountViewDetail.takeIf { it.isNotBlank() }?.let(UiText::Literal)
                ?: msg(MountCopyKey.PROC_MOUNT_FALLBACK)
            else -> null
        }
        val procRow = MountDetailRowCopy(msg(MountCopyKey.HEADER_PROC_MOUNT_VIEW), procValue, procStatus, detail,
            detailMonospace = detail != null)

        val z = report.zygoteNext
        val zValue = when (z.state) {
            MountZygoteNextState.PENDING -> msg(MountCopyKey.VALUE_PENDING)
            MountZygoteNextState.UNSUPPORTED -> msg(MountCopyKey.VALUE_REQUIRES_ANDROID_17)
            MountZygoteNextState.UNAVAILABLE -> msg(MountCopyKey.VALUE_UNAVAILABLE)
            MountZygoteNextState.READY -> if (z.leakDetected) msg(MountCopyKey.VALUE_ROOT_MOUNT) else when (z.namespaceAssessment) {
                MountZygoteNextNamespaceAssessment.PRIVATE_ANOMALY, MountZygoteNextNamespaceAssessment.INCONSISTENT ->
                    msg(MountCopyKey.VALUE_NAMESPACE_OBSERVATION)
                MountZygoteNextNamespaceAssessment.UNVERIFIED -> msg(MountCopyKey.VALUE_COVERAGE_UNVERIFIED)
                MountZygoteNextNamespaceAssessment.LIKELY_INIT -> msg(MountCopyKey.VALUE_CLEAN)
            }
        }
        val zStatus = when (z.state) {
            MountZygoteNextState.PENDING, MountZygoteNextState.UNSUPPORTED, MountZygoteNextState.UNAVAILABLE -> statusInfo()
            MountZygoteNextState.READY -> if (z.leakDetected) DetectorStatus.danger() else if (z.namespaceAssessment == MountZygoteNextNamespaceAssessment.LIKELY_INIT) DetectorStatus.allClear() else statusInfo()
        }
        val marker = z.dangerousMarkers.joinToString("\n") { "${it.labels.joinToString("+")}: ${it.rawLine}" }
        val zDetail = when {
            marker.isNotBlank() -> UiText.Literal(marker)
            z.state == MountZygoteNextState.UNAVAILABLE && z.errorDetail.isNotBlank() -> UiText.Literal(z.errorDetail)
            z.state == MountZygoteNextState.READY -> when (z.namespaceAssessment) {
                MountZygoteNextNamespaceAssessment.LIKELY_INIT -> msg(MountCopyKey.NAMESPACE_ASSESSMENT_LIKELY_INIT)
                MountZygoteNextNamespaceAssessment.PRIVATE_ANOMALY -> msg(MountCopyKey.NAMESPACE_ASSESSMENT_PRIVATE_ANOMALY)
                MountZygoteNextNamespaceAssessment.INCONSISTENT -> msg(MountCopyKey.NAMESPACE_ASSESSMENT_INCONSISTENT)
                MountZygoteNextNamespaceAssessment.UNVERIFIED -> msg(MountCopyKey.NAMESPACE_ASSESSMENT_UNVERIFIED,
                    lit(z.namespaceAssessmentDetail.ifBlank { "unverified" }))
            }
            else -> null
        }
        return listOf(procRow, MountDetailRowCopy(msg(MountCopyKey.HEADER_ZYGOTE_MOUNT_VIEW), zValue, zStatus, zDetail, detailMonospace = marker.isNotBlank()))
    }

    private fun impacts(report: MountReport): List<MountImpactItemCopy> = buildList {
        if (report.stage == MountStage.LOADING) {
            add(MountImpactItemCopy(msg(MountCopyKey.IMPACT_LOADING), statusInfo())); return@buildList
        }
        if (report.zygoteNext.leakDetected) add(MountImpactItemCopy(msg(MountCopyKey.IMPACT_ZYGOTE_EXPOSURE), DetectorStatus.danger()))
        if (report.procMountViewTokenHit) add(MountImpactItemCopy(msg(MountCopyKey.IMPACT_ROOT_TOKEN), DetectorStatus.danger()))
        else if (report.procMountViewDivergent) add(MountImpactItemCopy(msg(MountCopyKey.IMPACT_DIVERGENT), DetectorStatus.warning()))
        if (report.stage == MountStage.FAILED) {
            add(MountImpactItemCopy(report.errorMessage?.let(UiText::Literal) ?: msg(MountCopyKey.IMPACT_FAILED_DEFAULT), statusError()))
            return@buildList
        }
        report.impacts.filterNot { impact ->
            (report.zygoteNext.leakDetected || report.procMountViewTokenHit || report.procMountViewDivergent) &&
                impact.severity == MountFindingSeverity.SAFE
        }.forEach { impact ->
            val text = impact.kind?.let { runCatching { MountCopyKey.valueOf("IMPACT_${it.name}") }.getOrNull() }
                ?.let { key -> if (key == MountCopyKey.IMPACT_PERMISSION_BOUNDARIES) msg(key, lit(report.permissionDenied.toString())) else msg(key) }
                ?: UiText.Literal(impact.text)
            add(MountImpactItemCopy(text, severityStatus(impact.severity)))
        }
    }

    private fun methodRows(report: MountReport): List<MountDetailRowCopy> {
        val kinds = listOf(
            MountMethodKind.STARTUP_PRELOAD, MountMethodKind.ZYGOTE_NEXT, MountMethodKind.ANONYMOUS_DEVICE,
            MountMethodKind.PATH_PROBES, MountMethodKind.SHELL_TMP, MountMethodKind.PROC_MOUNTS,
            MountMethodKind.PROC_MAPS, MountMethodKind.PROC_MOUNTINFO, MountMethodKind.FILESYSTEM_PROBES,
            MountMethodKind.STATX_CROSS_CHECK,
        )
        if (report.stage != MountStage.READY) {
            val value = msg(if (report.stage == MountStage.LOADING) MountCopyKey.VALUE_PENDING else MountCopyKey.VALUE_FAILED)
            val status = if (report.stage == MountStage.LOADING) statusInfo() else statusError()
            return kinds.map { MountDetailRowCopy(methodLabel(it), value, status) }
        }
        return report.methods.map { result ->
            val summary = when (result.summaryKind) {
                MountMethodSummaryKind.HITS -> result.summaryCount?.let { pluralText(MountCopyKey.COUNT_HITS, it) } ?: UiText.Literal(result.summary)
                MountMethodSummaryKind.SIGNALS -> result.summaryCount?.let { pluralText(MountCopyKey.COUNT_SIGNALS, it) } ?: UiText.Literal(result.summary)
                MountMethodSummaryKind.REVIEW_ITEMS -> result.summaryCount?.let { pluralText(MountCopyKey.COUNT_REVIEW_ITEMS, it) } ?: UiText.Literal(result.summary)
                MountMethodSummaryKind.ROOT_MOUNTS -> result.summaryCount?.let { pluralText(MountCopyKey.COUNT_ROOT_MOUNTS, it) } ?: UiText.Literal(result.summary)
                MountMethodSummaryKind.ZYGISK_RIRU -> msg(MountCopyKey.SUMMARY_METHOD_ZYGISK_RIRU)
                MountMethodSummaryKind.OVERLAYFS_SYSTEM -> msg(MountCopyKey.SUMMARY_METHOD_OVERLAYFS_SYSTEM)
                MountMethodSummaryKind.SUPPORT_PRESENT -> msg(MountCopyKey.SUMMARY_METHOD_SUPPORT_PRESENT)
                MountMethodSummaryKind.SOURCE_OBSERVED -> msg(MountCopyKey.SUMMARY_METHOD_SOURCE_OBSERVED)
                MountMethodSummaryKind.PARTIAL_COVERAGE -> msg(MountCopyKey.SUMMARY_METHOD_PARTIAL_COVERAGE)
                MountMethodSummaryKind.PARTIAL -> msg(MountCopyKey.SUMMARY_METHOD_PARTIAL)
                MountMethodSummaryKind.OBSERVATION -> msg(MountCopyKey.SUMMARY_METHOD_OBSERVATION)
                MountMethodSummaryKind.UNAVAILABLE -> msg(MountCopyKey.SUMMARY_METHOD_UNAVAILABLE)
                MountMethodSummaryKind.PENDING -> msg(MountCopyKey.SUMMARY_METHOD_PENDING)
                MountMethodSummaryKind.REQUIRES_ANDROID_17 -> msg(MountCopyKey.SUMMARY_METHOD_REQUIRES_ANDROID_17)
                MountMethodSummaryKind.CLEAN -> msg(MountCopyKey.SUMMARY_METHOD_CLEAN)
                MountMethodSummaryKind.UNSUPPORTED -> msg(MountCopyKey.SUMMARY_METHOD_UNSUPPORTED)
                MountMethodSummaryKind.INCONCLUSIVE -> msg(MountCopyKey.SUMMARY_METHOD_INCONCLUSIVE)
                MountMethodSummaryKind.GAPS_OBSERVED -> msg(MountCopyKey.SUMMARY_METHOD_GAPS_OBSERVED)
                MountMethodSummaryKind.NO_GAPS_OBSERVED -> msg(MountCopyKey.SUMMARY_METHOD_NO_GAPS_OBSERVED)
                MountMethodSummaryKind.LITERAL_MOUNT_ID_DIFFERS -> msg(MountCopyKey.SUMMARY_METHOD_LITERAL_MOUNT_ID_DIFFERS)
                MountMethodSummaryKind.ZYGOTE_ROOT_MOUNTS -> result.summaryCount?.let { pluralText(MountCopyKey.COUNT_ROOT_MOUNTS, it) } ?: msg(MountCopyKey.SUMMARY_METHOD_ROOT_MOUNTS)
                MountMethodSummaryKind.NAMESPACE_OBSERVATION -> msg(MountCopyKey.SUMMARY_METHOD_NAMESPACE_OBSERVATION)
                MountMethodSummaryKind.MOUNT_ROOT -> msg(MountCopyKey.SUMMARY_METHOD_MOUNT_ROOT)
                MountMethodSummaryKind.COVERAGE_UNVERIFIED -> msg(MountCopyKey.SUMMARY_METHOD_COVERAGE_UNVERIFIED)
                null -> UiText.Literal(result.summary)
            }
            val detail = methodDetail(result)
            val status = when (result.outcome) {
                MountMethodOutcome.CLEAN -> DetectorStatus.allClear()
                MountMethodOutcome.WARNING -> DetectorStatus.warning()
                MountMethodOutcome.DANGER -> DetectorStatus.danger()
                MountMethodOutcome.SUPPORT -> statusInfo()
            }
            val label = result.kind?.let(::methodLabel) ?: UiText.Literal(result.label)
            MountDetailRowCopy(label, summary, status, detail, detailMonospace = result.detailKind != null)
        }
    }

    private fun methodLabel(kind: MountMethodKind): UiText = msg(when (kind) {
        MountMethodKind.STARTUP_PRELOAD -> MountCopyKey.METHOD_STARTUP_PRELOAD
        MountMethodKind.ZYGOTE_NEXT -> MountCopyKey.METHOD_ZYGOTE_NEXT
        MountMethodKind.ANONYMOUS_DEVICE -> MountCopyKey.METHOD_ANONYMOUS_DEVICE
        MountMethodKind.PATH_PROBES -> MountCopyKey.METHOD_PATH_PROBES
        MountMethodKind.SHELL_TMP -> MountCopyKey.METHOD_SHELL_TMP
        MountMethodKind.PROC_MOUNTS -> MountCopyKey.SOURCE_PROC_MOUNTS
        MountMethodKind.PROC_MAPS -> MountCopyKey.SOURCE_PROC_MAPS
        MountMethodKind.PROC_MOUNTINFO -> MountCopyKey.SOURCE_PROC_MOUNTINFO
        MountMethodKind.FILESYSTEM_PROBES -> MountCopyKey.METHOD_FILESYSTEM_PROBES
        MountMethodKind.STATX_CROSS_CHECK -> MountCopyKey.METHOD_STATX
    })

    private fun methodDetail(result: MountMethodResult): UiText? {
        if (result.detailKind == MountMethodDetailKind.RAW) return result.detail?.let(UiText::Literal)
        if (result.detail.isNullOrBlank()) return null
        val args = result.copyArgs.map { TextArg.Literal(it) }
        val detail = result.detail
        val fixed = when (result.detailKind) {
            MountMethodDetailKind.ANONYMOUS_FALLBACK -> msg(MountCopyKey.METHOD_DETAIL_ANONYMOUS_FALLBACK)
            else -> when (result.kind) {
            MountMethodKind.STARTUP_PRELOAD -> msg(MountCopyKey.METHOD_DETAIL_STARTUP)
            MountMethodKind.PATH_PROBES -> if (args.isNotEmpty()) msg(MountCopyKey.METHOD_DETAIL_PATH, *args.toTypedArray()) else null
            MountMethodKind.SHELL_TMP -> if (args.isNotEmpty()) msg(MountCopyKey.METHOD_DETAIL_SHELL_TMP, *args.toTypedArray()) else null
            MountMethodKind.PROC_MOUNTS -> msg(MountCopyKey.METHOD_DETAIL_MOUNTS)
            MountMethodKind.PROC_MAPS -> msg(MountCopyKey.METHOD_DETAIL_MAPS)
            MountMethodKind.PROC_MOUNTINFO -> msg(MountCopyKey.METHOD_DETAIL_MOUNTINFO)
            MountMethodKind.FILESYSTEM_PROBES -> msg(MountCopyKey.METHOD_DETAIL_FILESYSTEM)
            MountMethodKind.STATX_CROSS_CHECK -> msg(MountCopyKey.METHOD_DETAIL_STATX)
            else -> null
            }
        }
        return fixed ?: detail?.let(UiText::Literal)
    }

    private fun scanRows(report: MountReport): List<MountDetailRowCopy> {
        val keys = listOf(
            MountCopyKey.METHOD_STARTUP_PRELOAD, MountCopyKey.HEADER_PRELOAD_CONTEXT, MountCopyKey.HEADER_PRELOAD_FINDINGS,
            MountCopyKey.HEADER_MOUNT_ENTRIES, MountCopyKey.HEADER_MOUNTINFO_ENTRIES, MountCopyKey.HEADER_MAP_LINES,
            MountCopyKey.HEADER_PERMISSION_DENIED, MountCopyKey.FACT_COVERAGE,
            MountCopyKey.HEADER_MOUNTS_READABLE, MountCopyKey.HEADER_MOUNTINFO_READABLE, MountCopyKey.HEADER_MAPS_READABLE,
            MountCopyKey.HEADER_STATX_SUPPORT,
        )
        if (report.stage != MountStage.READY) {
            val value = msg(if (report.stage == MountStage.LOADING) MountCopyKey.VALUE_PENDING else MountCopyKey.VALUE_ERROR)
            val status = if (report.stage == MountStage.LOADING) statusInfo() else statusError()
            return keys.map { MountDetailRowCopy(msg(it), value, status) }
        }
        fun row(key: MountCopyKey, value: UiText, status: DetectorStatus) = MountDetailRowCopy(msg(key), value, status)
        fun yesNo(value: Boolean) = msg(if (value) MountCopyKey.VALUE_YES else MountCopyKey.VALUE_NO)
        fun boolStatus(value: Boolean) = if (value) DetectorStatus.allClear() else statusInfo()
        val preloadAvailable = report.earlyPreloadAvailable
        val preloadDetected = preloadAvailable && (hasDangerPreload(report) || hasWarningPreload(report))
        val preloadValue = when {
            !preloadAvailable -> msg(MountCopyKey.VALUE_UNAVAILABLE)
            preloadDetected -> msg(MountCopyKey.VALUE_DETECTED)
            report.earlyPreloadFindingCount > 0 -> msg(MountCopyKey.VALUE_OBSERVATION)
            else -> msg(MountCopyKey.VALUE_CLEAN)
        }
        val preloadStatus = when {
            !preloadAvailable -> statusInfo()
            hasDangerPreload(report) -> DetectorStatus.danger()
            hasWarningPreload(report) -> DetectorStatus.warning()
            report.earlyPreloadFindingCount > 0 -> statusInfo()
            else -> DetectorStatus.allClear()
        }
        val contextValue = when {
            !preloadAvailable -> msg(MountCopyKey.VALUE_NA)
            report.earlyPreloadContextValid -> msg(MountCopyKey.VALUE_FRESH)
            else -> msg(MountCopyKey.VALUE_STALE)
        }
        val permStatus = if (report.permissionDenied == 0) DetectorStatus.allClear() else statusInfo()
        return listOf(
            row(MountCopyKey.METHOD_STARTUP_PRELOAD, preloadValue, preloadStatus),
            row(MountCopyKey.HEADER_PRELOAD_CONTEXT, contextValue,
                if (preloadAvailable && report.earlyPreloadContextValid) DetectorStatus.allClear() else statusInfo()),
            row(MountCopyKey.HEADER_PRELOAD_FINDINGS,
                if (preloadAvailable) countText(report.earlyPreloadFindingCount) else msg(MountCopyKey.VALUE_NA), preloadStatus),
            row(MountCopyKey.HEADER_MOUNT_ENTRIES, countText(report.mountEntryCount), statusInfo()),
            row(MountCopyKey.HEADER_MOUNTINFO_ENTRIES, countText(report.mountInfoEntryCount), statusInfo()),
            row(MountCopyKey.HEADER_MAP_LINES, countText(report.mapLineCount), statusInfo()),
            row(MountCopyKey.HEADER_PERMISSION_DENIED, countText(report.permissionDenied), permStatus),
            row(MountCopyKey.FACT_COVERAGE, pluralText(MountCopyKey.VALUE_PERCENT, coveragePercent(report)), permStatus),
            row(MountCopyKey.HEADER_MOUNTS_READABLE, yesNo(report.mountsReadable), boolStatus(report.mountsReadable)),
            row(MountCopyKey.HEADER_MOUNTINFO_READABLE, yesNo(report.mountInfoReadable), boolStatus(report.mountInfoReadable)),
            row(MountCopyKey.HEADER_MAPS_READABLE, yesNo(report.mapsReadable), boolStatus(report.mapsReadable)),
            row(MountCopyKey.HEADER_STATX_SUPPORT, yesNo(report.statxSupported),
                if (report.statxSupported) DetectorStatus.allClear() else statusInfo()),
        )
    }

    private fun countText(value: Int): UiText = pluralText(MountCopyKey.COUNT, value)
    private fun pluralText(key: MountCopyKey, value: Int): UiText = UiText.Plural(key, value.toLong(), listOf(TextArg.Count(value.toLong())))
    private fun msg(key: MountCopyKey, vararg args: TextArg): UiText = UiText.Message(key, args.toList())
    private fun lit(value: String): TextArg = TextArg.Literal(value)
    private fun statusInfo(): DetectorStatus = DetectorStatus.info(InfoKind.SUPPORT)
    private fun statusError(): DetectorStatus = DetectorStatus.info(InfoKind.ERROR)
    private fun hasDangerPreload(report: MountReport): Boolean =
        report.findings.any { it.origin != MountFindingOrigin.RUNTIME && it.severity == MountFindingSeverity.DANGER }
    private fun hasWarningPreload(report: MountReport): Boolean =
        report.findings.any { it.origin == MountFindingOrigin.STARTUP_PRELOAD && it.severity == MountFindingSeverity.WARNING }
    private fun hasOnlyPreloadEvidence(report: MountReport): Boolean {
        if (report.zygoteNext.leakDetected || report.procMountViewTokenHit || report.procMountViewDivergent) return false
        val relevant = report.findings.filter { it.severity == MountFindingSeverity.DANGER || it.severity == MountFindingSeverity.WARNING }
        return relevant.isNotEmpty() && relevant.all { it.origin == MountFindingOrigin.STARTUP_PRELOAD }
    }
    private fun zygoteMarkerSummary(z: MountZygoteNextReport): String =
        z.dangerousMarkers.joinToString(", ") { it.labels.joinToString("+") }.ifBlank { "root mount" }
}
