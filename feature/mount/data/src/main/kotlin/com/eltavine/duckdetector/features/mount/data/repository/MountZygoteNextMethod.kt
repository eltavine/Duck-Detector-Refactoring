/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.features.mount.data.repository

import com.eltavine.duckdetector.capability.earlypreload.data.EarlyMountPreloadResult
import com.eltavine.duckdetector.features.mount.data.native.MountNativeSnapshot
import com.eltavine.duckdetector.features.mount.data.probes.ShellTmpConcealmentProbeResult
import com.eltavine.duckdetector.features.mount.domain.MountAnonymousDeviceState
import com.eltavine.duckdetector.features.mount.domain.MountFinding
import com.eltavine.duckdetector.features.mount.domain.MountFindingGroup
import com.eltavine.duckdetector.features.mount.domain.MountFindingKind
import com.eltavine.duckdetector.features.mount.domain.MountFindingOrigin
import com.eltavine.duckdetector.features.mount.domain.MountFindingSeverity
import com.eltavine.duckdetector.features.mount.domain.MountMethodDetailKind
import com.eltavine.duckdetector.features.mount.domain.MountMethodKind
import com.eltavine.duckdetector.features.mount.domain.MountMethodOutcome
import com.eltavine.duckdetector.features.mount.domain.MountMethodResult
import com.eltavine.duckdetector.features.mount.domain.MountMethodSummaryKind
import com.eltavine.duckdetector.features.mount.domain.MountZygoteNextExposure
import com.eltavine.duckdetector.features.mount.domain.MountZygoteNextNamespaceAssessment
import com.eltavine.duckdetector.features.mount.domain.MountZygoteNextReport
import com.eltavine.duckdetector.features.mount.domain.MountZygoteNextState

internal fun buildZygoteNextMethod(
    zygoteNext: MountZygoteNextReport,
): MountMethodResult {
    val readySummaryKind = when {
        zygoteNext.exposure == MountZygoteNextExposure.ROOT_MOUNT_EXPOSURE -> MountMethodSummaryKind.ZYGOTE_ROOT_MOUNTS
        zygoteNext.namespaceAssessment == MountZygoteNextNamespaceAssessment.PRIVATE_ANOMALY -> MountMethodSummaryKind.NAMESPACE_OBSERVATION
        zygoteNext.namespaceAssessment == MountZygoteNextNamespaceAssessment.INCONSISTENT -> MountMethodSummaryKind.NAMESPACE_OBSERVATION
        !zygoteNext.hasInitNamespaceCoverage -> MountMethodSummaryKind.COVERAGE_UNVERIFIED
        else -> MountMethodSummaryKind.CLEAN
    }
    return MountMethodResult(
        label = "Zygote next mount view",
        summary = when (zygoteNext.state) {
            MountZygoteNextState.PENDING -> "Pending"
            MountZygoteNextState.UNSUPPORTED -> "Requires Android 17"
            MountZygoteNextState.UNAVAILABLE -> "Unavailable"
            MountZygoteNextState.READY -> when (readySummaryKind) {
                MountMethodSummaryKind.ZYGOTE_ROOT_MOUNTS ->
                    "ROOT_MOUNT_EXPOSURE: ${zygoteNext.dangerousMarkers.size} root mount(s)"
                MountMethodSummaryKind.NAMESPACE_OBSERVATION -> "Namespace observation"
                MountMethodSummaryKind.COVERAGE_UNVERIFIED -> "Coverage unverified"
                else -> "Clean"
            }
        },
        outcome = when (zygoteNext.state) {
            MountZygoteNextState.PENDING,
            MountZygoteNextState.UNSUPPORTED,
            MountZygoteNextState.UNAVAILABLE -> MountMethodOutcome.SUPPORT

            MountZygoteNextState.READY -> when {
                zygoteNext.leakDetected -> MountMethodOutcome.DANGER
                zygoteNext.namespaceAssessment == MountZygoteNextNamespaceAssessment.PRIVATE_ANOMALY ||
                    zygoteNext.namespaceAssessment == MountZygoteNextNamespaceAssessment.INCONSISTENT -> MountMethodOutcome.SUPPORT

                !zygoteNext.hasInitNamespaceCoverage -> MountMethodOutcome.SUPPORT
                else -> MountMethodOutcome.CLEAN
            }
        },
        detail = buildZygoteNextMethodDetail(zygoteNext),
        kind = MountMethodKind.ZYGOTE_NEXT,
        summaryKind = when (zygoteNext.state) {
            MountZygoteNextState.PENDING -> MountMethodSummaryKind.PENDING
            MountZygoteNextState.UNSUPPORTED -> MountMethodSummaryKind.REQUIRES_ANDROID_17
            MountZygoteNextState.UNAVAILABLE -> MountMethodSummaryKind.UNAVAILABLE
            MountZygoteNextState.READY -> readySummaryKind
        },
        summaryCount = zygoteNext.dangerousMarkers.size.takeIf {
            zygoteNext.state == MountZygoteNextState.READY &&
                readySummaryKind == MountMethodSummaryKind.ZYGOTE_ROOT_MOUNTS
        },
        detailKind = when (zygoteNext.state) {
            MountZygoteNextState.PENDING -> MountMethodDetailKind.FIXED
            MountZygoteNextState.UNSUPPORTED,
            MountZygoteNextState.UNAVAILABLE -> MountMethodDetailKind.RAW
            MountZygoteNextState.READY -> MountMethodDetailKind.ZYGOTE_READY
        },
        copyArgs = if (zygoteNext.state == MountZygoteNextState.READY) {
            listOf(
                zygoteNext.mainPropagation,
                zygoteNext.mainMountCount.toString(),
                zygoteNext.mainMinimumMountId.toString(),
                zygoteNext.mainMaximumMountId.toString(),
                zygoteNext.isolatedPropagation,
                zygoteNext.isolatedMountCount.toString(),
                zygoteNext.isolatedMinimumMountId.toString(),
                zygoteNext.isolatedMaximumMountId.toString(),
            )
        } else {
            emptyList()
        },
        namespaceAssessment = zygoteNext.namespaceAssessment,
        namespaceReasons = zygoteNext.namespaceCoverageReasons,
    )
}

private fun buildZygoteNextMethodDetail(report: MountZygoteNextReport): String {
    return when (report.state) {
        MountZygoteNextState.PENDING -> "Waiting for the Android 17 native isolated service."
        MountZygoteNextState.UNSUPPORTED,
        MountZygoteNextState.UNAVAILABLE -> report.errorDetail

        MountZygoteNextState.READY -> buildString {
            append("Compares the classic app mount view with an Android 17 zygote_next native isolated process. ")
            append(report.namespaceAssessmentDetail)
            append(' ')
            append("main={propagation=")
            append(report.mainPropagation.ifBlank { "unclassified" })
            append(", mounts=${report.mainMountCount}, ids=")
            append(report.mainMinimumMountId)
            append("..")
            append(report.mainMaximumMountId)
            append("}; isolated={propagation=")
            append(report.isolatedPropagation.ifBlank { "unclassified" })
            append(", mounts=${report.isolatedMountCount}, ids=")
            append(report.isolatedMinimumMountId)
            append("..")
            append(report.isolatedMaximumMountId)
            append("}. Shared propagation plus lower root/minimum and anchor mount IDs is the stock route signature; root-managed mount records are the direct exposure signal.")
        }
    }
}
