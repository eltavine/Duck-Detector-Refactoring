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

package com.eltavine.duckdetector.features.virtualization.data.probes

import com.eltavine.duckdetector.core.copy.DomainCopyText

import android.app.Application
import android.content.Context
import android.os.Process
import com.eltavine.duckdetector.capability.helperprocess.data.UidIdentityCollector
import com.eltavine.duckdetector.features.virtualization.data.rules.VirtualizationHostAppsCatalog
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyText
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignal
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.rawArg

data class UidIdentityProbeResult(
    val uid: Int = -1,
    val applicationUid: Int = -1,
    val packageName: String = "",
    val processName: String = "",
    val uidName: String = "",
    val packagesForUid: List<String> = emptyList(),
    val hitCount: Int = 0,
    val signals: List<VirtualizationSignal> = emptyList(),
    val hostPackageHit: Boolean = false,
)

open class UidIdentityProbe(
    context: Context? = null,
    uidProvider: () -> Int = { Process.myUid() },
    processNameProvider: () -> String = { Application.getProcessName() },
) {
    private val collector = UidIdentityCollector(context, uidProvider, processNameProvider)

    open fun probe(): UidIdentityProbeResult {
        val observation = collector.collect() ?: return UidIdentityProbeResult()
        return evaluate(
            uid = observation.uid,
            applicationUid = observation.applicationUid,
            packageName = observation.packageName,
            processName = observation.processName,
            uidName = observation.uidName,
            packagesForUid = observation.packagesForUid,
        )
    }

    internal fun evaluate(
        uid: Int,
        applicationUid: Int,
        packageName: String,
        processName: String,
        uidName: String,
        packagesForUid: List<String>,
    ): UidIdentityProbeResult {
        val signals = mutableListOf<VirtualizationSignal>()
        val hostPackages =
            packagesForUid.filter { VirtualizationHostAppsCatalog.targetByPackage.containsKey(it) }

        if (uid >= 0 && applicationUid >= 0 && uid != applicationUid) {
            signals += VirtualizationSignal(
                id = "virt_uid_app_mismatch",
                label = "Application UID mismatch",
                value = "Danger",
                group = VirtualizationSignalGroup.CONSISTENCY,
                severity = VirtualizationSignalSeverity.DANGER,
                detail = "Process.myUid=$uid applicationInfo.uid=$applicationUid",
                detailMonospace = true,
                labelCopy = message(VirtualizationCopyId.SIGNAL_LABEL_APPLICATION_UID_MISMATCH),
                valueCopy = message(VirtualizationCopyId.VALUE_DANGER),
            )
        }

        if (hostPackages.isNotEmpty()) {
            signals += VirtualizationSignal(
                id = "virt_uid_host_package",
                label = "Host package shares UID",
                value = hostPackages.joinToString(separator = ", "),
                group = VirtualizationSignalGroup.CONSISTENCY,
                severity = VirtualizationSignalSeverity.DANGER,
                detail = buildString {
                    append("packagesForUid(")
                    append(uid)
                    append(")=\n")
                    append(packagesForUid.joinToString(separator = "\n"))
                },
                detailMonospace = true,
                labelCopy = message(VirtualizationCopyId.SIGNAL_LABEL_HOST_PACKAGE_SHARES_UID),
                valueCopy = DomainCopyText.Literal(hostPackages.joinToString(separator = ", ")),
            )
        }

        if (uid >= 0 && packageName.isNotBlank() && packageName !in packagesForUid) {
            signals += VirtualizationSignal(
                id = "virt_uid_missing_self",
                label = "Current package missing from UID",
                value = packageName,
                group = VirtualizationSignalGroup.CONSISTENCY,
                severity = VirtualizationSignalSeverity.DANGER,
                detail = buildString {
                    append("packagesForUid(")
                    append(uid)
                    append(")=\n")
                    append(packagesForUid.joinToString(separator = "\n").ifBlank { "<empty>" })
                },
                detailMonospace = true,
                labelCopy = message(VirtualizationCopyId.SIGNAL_LABEL_UID_MISSING_SELF),
                valueCopy = DomainCopyText.Literal(packageName),
            )
        }

        if (uid >= 0 && uidName.isBlank()) {
            signals += VirtualizationSignal(
                id = "virt_uid_name_blank",
                label = "UID name unavailable",
                value = "Review",
                group = VirtualizationSignalGroup.CONSISTENCY,
                severity = VirtualizationSignalSeverity.WARNING,
                detail = "PackageManager.getNameForUid($uid) returned no stable name.",
                detailMonospace = true,
                labelCopy = message(VirtualizationCopyId.SIGNAL_LABEL_UID_NAME_UNAVAILABLE),
                valueCopy = message(VirtualizationCopyId.VALUE_REVIEW),
                detailCopy = message(
                    VirtualizationCopyId.SIGNAL_UID_NAME_UNAVAILABLE_DETAIL,
                    rawArg(uid.toString()),
                ),
            )
        }

        if (processName.isNotBlank() && packageName.isNotBlank() && !processName.startsWith(
                packageName
            )
        ) {
            signals += VirtualizationSignal(
                id = "virt_uid_process_name",
                label = "Unexpected process identity",
                value = processName,
                group = VirtualizationSignalGroup.CONSISTENCY,
                severity = VirtualizationSignalSeverity.WARNING,
                detail = "Expected process name to start with $packageName",
                detailMonospace = true,
                labelCopy = message(VirtualizationCopyId.SIGNAL_LABEL_UNEXPECTED_PROCESS),
                valueCopy = DomainCopyText.Literal(processName),
                detailCopy = message(
                    VirtualizationCopyId.SIGNAL_PROCESS_IDENTITY_DETAIL,
                    rawArg(packageName),
                ),
            )
        }

        return UidIdentityProbeResult(
            uid = uid,
            applicationUid = applicationUid,
            packageName = packageName,
            processName = processName,
            uidName = uidName,
            packagesForUid = packagesForUid,
            hitCount = signals.count {
                it.severity == VirtualizationSignalSeverity.DANGER ||
                        it.severity == VirtualizationSignalSeverity.WARNING
            },
            signals = signals,
            hostPackageHit = hostPackages.isNotEmpty(),
        )
    }
}
