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

package com.eltavine.duckdetector.features.nativeroot.data.repository

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingSeverity
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethod
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodResult

private fun message(key: NativeRootCopyId, vararg args: TextArg) = DomainCopyText.Message(key, *args)
private fun plural(key: NativeRootCopyId, count: Long): UiText = DomainCopyText.Plural(key, count, listOf(DomainCopyArg.Count(count)))
private fun literal(value: String) = DomainCopyText.Literal(value)

/** Display label for every method row, including placeholder rows before evidence arrives. */
fun NativeRootMethod.displayLabel(): UiText = message(
    when (this) {
        NativeRootMethod.KSU_READONLY_SUPERCALL -> NativeRootCopyId.ROW_KSU_SUPERCALL
        NativeRootMethod.NR_SUPERCALL_PROBE -> NativeRootCopyId.METHOD_ROW_NR_SUPERCALL
        NativeRootMethod.KERNELPATCH_SUPERKEY -> NativeRootCopyId.METHOD_ROW_SUPERKEY
        NativeRootMethod.DEVPTS_PERMISSION_CHECK -> NativeRootCopyId.METHOD_ROW_DEVPTS
        NativeRootMethod.PERMISSION_BOUNDARY_CHECK -> NativeRootCopyId.METHOD_ROW_PERMISSION_BOUNDARY
        NativeRootMethod.PRCTL_PROBE -> NativeRootCopyId.ROW_KERNELSU_PRCTL
        NativeRootMethod.SUSFS_SIDE_CHANNEL -> NativeRootCopyId.ROW_SUSFS
        NativeRootMethod.SELF_PROCESS_IOC -> NativeRootCopyId.ROW_SELF_PROCESS_IOC
        NativeRootMethod.ISOLATED_MOUNT_DRIFT -> NativeRootCopyId.ROW_ISOLATED_MOUNT_DRIFT
        NativeRootMethod.KSU_MANAGER_FINGERPRINT -> NativeRootCopyId.ROW_MANAGER_FINGERPRINT
        NativeRootMethod.KSU_THRONE_HUNT -> NativeRootCopyId.ROW_THRONE_HUNT
        NativeRootMethod.KSU_WRAPPER_REFERENCE_LEAK -> NativeRootCopyId.METHOD_ROW_WRAPPER_LEAK
        NativeRootMethod.RUNTIME_ARTIFACTS -> NativeRootCopyId.ROW_RUNTIME_PATHS
        NativeRootMethod.CGROUP_LEAKAGE -> NativeRootCopyId.ROW_CGROUP_LEAKAGE
        NativeRootMethod.KERNEL_TRACES -> NativeRootCopyId.METHOD_ROW_KERNEL_TRACES
        NativeRootMethod.PROPERTY_RESIDUE -> NativeRootCopyId.METHOD_ROW_PROPERTY_RESIDUE
        NativeRootMethod.TEMP_ROOT_ARTIFACTS -> NativeRootCopyId.METHOD_ROW_TEMP_ROOT
        NativeRootMethod.NATIVE_LIBRARY -> NativeRootCopyId.METHOD_ROW_NATIVE_LIBRARY
        NativeRootMethod.SIGNAL_SUMMARY -> NativeRootCopyId.METHOD_ROW_SIGNAL_SUMMARY
        NativeRootMethod.SELF_UIDS -> NativeRootCopyId.METHOD_ROW_SELF_UIDS
        NativeRootMethod.PRIVILEGED_IDENTITY -> NativeRootCopyId.METHOD_ROW_PRIVILEGED_IDENTITY
        NativeRootMethod.SOCK_DIAG -> NativeRootCopyId.METHOD_ROW_SOCK_DIAG
        NativeRootMethod.PAGE_PAIR -> NativeRootCopyId.METHOD_ROW_PAGE_PAIR
    },
)

internal fun NativeRootMethodResult.withArtifactCopy(evidence: NativeRootMethodEvidence): NativeRootMethodResult {
    if (copy != null) return this
    val c = evidence
    val copySummary: UiText
    val copyDetail: UiText
    when (method) {
        NativeRootMethod.ISOLATED_MOUNT_DRIFT -> {
            val m = c.mountNamespaceResult
            copySummary = when {
                m.signalCount > 0 && m.mountAnchorDriftCount > 0 ->
                    plural(NativeRootCopyId.PLURAL_ANCHOR_COUNT, m.mountAnchorDriftCount.toLong())
                m.signalCount > 0 ->
                    plural(NativeRootCopyId.PLURAL_DRIFT_HIT_COUNT, m.signalCount.toLong())
                m.isolatedProcessAvailable -> message(NativeRootCopyId.VALUE_CLEAN)
                else -> message(NativeRootCopyId.VALUE_UNAVAILABLE)
            }
            val prose = message(NativeRootCopyId.M_MOUNT_DRIFT_DETAIL)
            copyDetail = if (m.detail.isNotBlank()) {
                message(
                    NativeRootCopyId.M_MOUNT_DRIFT_DETAIL_RAW,
                    DomainCopyArg.Nested(prose),
                    DomainCopyArg.Nested(m.detailCopy ?: literal(m.detail)),
                )
            } else prose
        }
        NativeRootMethod.KSU_MANAGER_FINGERPRINT -> {
            val m = c.managerFingerprintResult
            copySummary = when {
                m.packagePresent && m.traitHitCount > 0 ->
                    message(NativeRootCopyId.M_TRAITS_VALUE, DomainCopyArg.Literal(m.traitHitCount.toString()))
                m.packagePresent -> message(NativeRootCopyId.VALUE_PRESENT)
                m.visibilityRestricted -> message(NativeRootCopyId.VALUE_SCOPED)
                else -> message(NativeRootCopyId.VALUE_UNAVAILABLE)
            }
            val prose = message(NativeRootCopyId.M_MANAGER_FP_DETAIL)
            copyDetail = if (m.detail.isNotBlank()) {
                message(
                    NativeRootCopyId.M_MANAGER_FP_DETAIL_RAW,
                    DomainCopyArg.Nested(prose),
                    DomainCopyArg.Nested(m.detailCopy ?: literal(m.detail)),
                )
            } else prose
        }
        NativeRootMethod.KSU_THRONE_HUNT -> {
            val m = c.throneHuntResult
            copySummary = when {
                m.watchDenied -> message(NativeRootCopyId.SCAN_HUNT_WATCH_DENIED)
                !m.available -> literal(m.failureStage)
                m.hitCount > 0 ->
                    plural(NativeRootCopyId.PLURAL_UNATTRIBUTED_EVENT_COUNT, m.hitCount.toLong())
                else -> message(NativeRootCopyId.SCAN_HUNT_NO_EVENTS)
            }
            val raw = buildString {
                append("collection=${m.collection.outcome.name}\nfailureStage=${m.failureStage}")
                append("\nopen=${m.directoryOpenCount} access=${m.directoryAccessCount} raw=${m.rawEventCount}")
                append(" invalid=${m.invalidEventCount} baseline=${m.baselineHitCount}")
                append("\nstimulus=${m.stimulusDetail}\n")
                if (m.detail.isNotBlank()) append(m.detail)
            }
            copyDetail = message(
                NativeRootCopyId.M_THRONE_HUNT_DETAIL_RAW,
                DomainCopyArg.Nested(message(NativeRootCopyId.M_THRONE_HUNT_DETAIL)),
                DomainCopyArg.Literal(raw),
            )
        }
        NativeRootMethod.RUNTIME_ARTIFACTS -> {
            copySummary = when {
                c.runtimeFindings.isNotEmpty() ->
                    plural(NativeRootCopyId.PLURAL_HIT_COUNT, c.runtimeFindings.size.toLong())
                c.snapshot.available -> message(NativeRootCopyId.VALUE_CLEAN)
                else -> message(NativeRootCopyId.VALUE_UNAVAILABLE)
            }
            fun section(key: NativeRootCopyId, value: String, copy: UiText?) =
                if (value.isBlank()) literal("") else message(key, DomainCopyArg.Nested(copy ?: literal(value)))
            copyDetail = message(
                NativeRootCopyId.M_RUNTIME_DETAIL,
                DomainCopyArg.Nested(
                    section(NativeRootCopyId.M_SECTION_SHELL_TMP, c.shellTmpDetail, c.shellTmpDetailCopy),
                ),
                DomainCopyArg.Nested(
                    section(NativeRootCopyId.M_SECTION_PROCESS_AUDIT, c.rootProcessDetail, c.rootProcessDetailCopy),
                ),
                DomainCopyArg.Nested(
                    section(NativeRootCopyId.M_SECTION_CGROUP_AUDIT, c.cgroupResult.detail, c.cgroupResult.detailCopy),
                ),
                DomainCopyArg.Nested(
                    section(
                        NativeRootCopyId.M_SECTION_MOUNT_DRIFT,
                        c.mountNamespaceResult.detail,
                        c.mountNamespaceResult.detailCopy,
                    ),
                ),
                DomainCopyArg.Nested(
                    section(
                        NativeRootCopyId.M_SECTION_MANAGER_FP,
                        c.managerFingerprintResult.detail,
                        c.managerFingerprintResult.detailCopy,
                    ),
                ),
            )
        }
        NativeRootMethod.CGROUP_LEAKAGE -> {
            val m = c.cgroupResult
            copySummary = if (m.hitCount > 0) plural(NativeRootCopyId.PLURAL_HIT_COUNT, m.hitCount.toLong())
            else message(if (m.available) NativeRootCopyId.VALUE_CLEAN else NativeRootCopyId.VALUE_UNAVAILABLE)
            copyDetail = if (m.detail.isBlank()) {
                message(NativeRootCopyId.M_CGROUP_DETAIL, DomainCopyArg.Literal(""))
            } else {
                message(
                    NativeRootCopyId.M_CGROUP_DETAIL,
                    DomainCopyArg.Nested(
                        message(
                            NativeRootCopyId.APPEND_LINE,
                            DomainCopyArg.Literal(" "),
                            DomainCopyArg.Nested(m.detailCopy ?: literal(m.detail)),
                        ),
                    ),
                )
            }
        }
        NativeRootMethod.KERNEL_TRACES -> {
            copySummary = if (c.kernelFindings.isNotEmpty())
                plural(NativeRootCopyId.PLURAL_SOURCE_COUNT, c.kernelFindings.size.toLong())
            else message(if (c.snapshot.available) NativeRootCopyId.VALUE_CLEAN else NativeRootCopyId.VALUE_UNAVAILABLE)
            copyDetail = message(NativeRootCopyId.M_KERNEL_TRACES_DETAIL)
        }
        NativeRootMethod.PROPERTY_RESIDUE -> {
            copySummary = if (c.propertyFindings.isNotEmpty())
                plural(NativeRootCopyId.PLURAL_HIT_COUNT, c.propertyFindings.size.toLong())
            else message(if (c.snapshot.available) NativeRootCopyId.VALUE_CLEAN else NativeRootCopyId.VALUE_UNAVAILABLE)
            copyDetail = message(NativeRootCopyId.M_PROPERTY_DETAIL)
        }
        NativeRootMethod.TEMP_ROOT_ARTIFACTS -> {
            val m = c.tempRootArtifactResult
            copySummary = when {
                m.cveExploitDetected -> literal("CVE-2026-43499")
                m.tempRootDetected -> plural(NativeRootCopyId.PLURAL_HIT_COUNT, m.hitCount.toLong())
                m.available -> message(NativeRootCopyId.VALUE_CLEAN)
                else -> message(NativeRootCopyId.VALUE_UNAVAILABLE)
            }
            copyDetail = message(NativeRootCopyId.M_TEMP_ROOT_DETAIL)
        }
        NativeRootMethod.NATIVE_LIBRARY -> {
            copySummary = message(if (c.snapshot.available) NativeRootCopyId.VALUE_LOADED else NativeRootCopyId.VALUE_UNAVAILABLE)
            copyDetail = message(NativeRootCopyId.M_NATIVE_LIBRARY_DETAIL)
        }
        NativeRootMethod.SIGNAL_SUMMARY -> {
            val direct = c.directFindings.count { it.severity != NativeRootFindingSeverity.INFO }
            val all = c.findings.count { it.severity != NativeRootFindingSeverity.INFO }
            copySummary = when {
                direct > 0 -> plural(NativeRootCopyId.PLURAL_DIRECT_COUNT, direct.toLong())
                all > 0 -> plural(NativeRootCopyId.PLURAL_INDIRECT_COUNT, all.toLong())
                c.findings.isNotEmpty() -> message(NativeRootCopyId.VALUE_OBSERVATIONS)
                c.snapshot.available -> message(NativeRootCopyId.VALUE_CLEAN)
                else -> message(NativeRootCopyId.VALUE_UNAVAILABLE)
            }
            copyDetail = message(NativeRootCopyId.M_SIGNAL_SUMMARY_DETAIL)
        }
        else -> return this
    }
    return copy(copy = NativeRootMethodCopy(summary = copySummary, detail = copyDetail))
}
