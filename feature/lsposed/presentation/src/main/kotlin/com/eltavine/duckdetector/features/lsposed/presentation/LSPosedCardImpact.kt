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

package com.eltavine.duckdetector.features.lsposed.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.hasReducedCoverage
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedText
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedImpactItemModel

internal fun buildImpactItems(
    report: LSPosedReport,
): List<Pair<LSPosedImpactItemModel, UiText>> = buildList {
    fun item(text: String, key: LSPosedCopyKey, status: DetectorStatus) {
        add(LSPosedImpactItemModel(text, status) to lsposedText(key))
    }

    val support = DetectorStatus.info(InfoKind.SUPPORT)
    when (report.stage) {
        LSPosedStage.LOADING -> item(
            "Gathering class, ClassLoader, Binder, runtime-artifact, logcat, package, SELinux policy, and native runtime evidence.",
            LSPosedCopyKey.IMPACT_LOADING,
            support,
        )
        LSPosedStage.FAILED -> {
            val error = report.errorMessage
            val copy = error?.let(::lsposedLiteral) ?: lsposedText(LSPosedCopyKey.IMPACT_FAILED_FALLBACK)
            add(LSPosedImpactItemModel(error ?: "LSPosed scan failed.", DetectorStatus.info(InfoKind.ERROR)) to copy)
        }
        LSPosedStage.READY -> {
            if (report.hasPackageManagerWarning()) {
                item(
                    "A deliberately invalid package reached PackageInstaller's user-action path instead of being rejected during validation. This supports a bypassed package manager validation chain in system_server; it does not identify LSPosed or a specific hook.",
                    LSPosedCopyKey.IMPACT_WARNING_PACKAGE_MANAGER,
                    DetectorStatus.warning(),
                )
            }
            when {
                report.hasDangerSignals -> {
                    item(
                        "Loaded Xposed classes, bridge fields, Binder bridge responses, runtime artifacts, logcat leaks, dirty SELinux policy rules, and native LSPosed keywords are stronger evidence than package residue because they touch the current process, live policy, or system services directly.",
                        LSPosedCopyKey.IMPACT_DANGER_1,
                        DetectorStatus.danger(),
                    )
                    item(
                        "This card still observes only a narrow runtime slice. Read it together with Memory, Native Root, Mount, and System Properties when the setup is actively hiding itself.",
                        LSPosedCopyKey.IMPACT_DANGER_2,
                        DetectorStatus.warning(),
                    )
                }
                report.hasWarningSignals -> {
                    when {
                        report.hasZygoteGroupWarning() -> item(
                            "The isolated helper's groups differ from the reviewed AOSP path. Review zygote or process setup changes; missing readproc alone does not prove a hook framework is active.",
                            LSPosedCopyKey.IMPACT_WARNING_ZYGOTE,
                            DetectorStatus.warning(),
                        )
                        report.hasStartupIoWarning() -> item(
                            "Review the ordinary and isolated counters, projected write counts and rank score. The comparison covers all threads and cannot identify a particular IPC exchange.",
                            LSPosedCopyKey.IMPACT_WARNING_STARTUP,
                            DetectorStatus.warning(),
                        )
                        report.hasResidueWarning() -> item(
                            "Manager packages, Xposed module meta-data, or dirty SELinux policy drift show framework or root-policy residue, but they do not prove the current process is hooked right now.",
                            LSPosedCopyKey.IMPACT_WARNING_GENERIC,
                            DetectorStatus.warning(),
                        )
                    }
                    item(
                        "Hardened setups can avoid exposing direct stack or class evidence in the current app, so yellow-only results still deserve correlation with other detector cards.",
                        LSPosedCopyKey.IMPACT_WARNING_COMMON,
                        support,
                    )
                }
                report.hasReducedCoverage() -> {
                    item(
                        "No LSPosed/Xposed signal surfaced from available probes, but one or more runtime evidence paths were unavailable.",
                        LSPosedCopyKey.IMPACT_REDUCED_1,
                        support,
                    )
                    item(
                        "This support-only result lowers confidence only for the probes that actually ran.",
                        LSPosedCopyKey.IMPACT_REDUCED_2,
                        support,
                    )
                }
                else -> {
                    item(
                        "The current app process did not expose LSPosed/Xposed class loading, Binder bridge behavior, or LSPosed-native runtime strings.",
                        LSPosedCopyKey.IMPACT_CLEAN_1,
                        DetectorStatus.allClear(),
                    )
                    item(
                        "A clean result lowers confidence in active LSPosed-style hooking for this process, but it does not prove the whole device is stock.",
                        LSPosedCopyKey.IMPACT_CLEAN_2,
                        support,
                    )
                }
            }
        }
    }
}

private fun LSPosedReport.hasResidueWarning(): Boolean {
    return managerPackageCount > 0 || moduleAppCount > 0 || policySignalCount > 0
}
