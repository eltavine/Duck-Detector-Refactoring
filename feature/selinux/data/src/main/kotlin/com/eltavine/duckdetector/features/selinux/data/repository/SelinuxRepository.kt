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

package com.eltavine.duckdetector.features.selinux.data.repository

import android.content.Context
import android.os.Build
import android.os.SystemClock
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.features.selinux.data.probes.SelinuxContextValidityProbe
import com.eltavine.duckdetector.features.selinux.data.probes.KsuTypesTimingProbe
import com.eltavine.duckdetector.features.selinux.data.probes.XxksuFdReuseProbe
import com.eltavine.duckdetector.features.selinux.data.probes.XxksuAccessTailProbe
import com.eltavine.duckdetector.features.selinux.data.probes.SocketContextProbe
import com.eltavine.duckdetector.features.selinux.data.probes.XxksuContextNulProbe
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxContextValidityCarrierManager
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxIsolatedProbeManager
import com.eltavine.duckdetector.capability.selinuxpolicy.data.isAppZygoteParentTimingKernelEnabled
import com.eltavine.duckdetector.features.selinux.data.probes.SelinuxAuditRuntimeProbe
import com.eltavine.duckdetector.features.selinux.data.probes.SelinuxIsolatedBoundaryProbe
import com.eltavine.duckdetector.features.selinux.data.probes.SelinuxTiocstiBoundaryProbe
import com.eltavine.duckdetector.features.selinux.data.probes.buildSelinuxHideTimingMethod
import com.eltavine.duckdetector.features.selinux.data.native.SelinuxHideTimingNativeBridge
import com.eltavine.duckdetector.features.selinux.data.native.SelinuxTiocstiBoundaryNativeBridge
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import com.eltavine.duckdetector.features.selinux.domain.SelinuxReport
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.features.selinux.domain.SelinuxStage
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class SelinuxRepository(
    context: Context? = null,
    private val auditRuntimeProbe: SelinuxAuditRuntimeProbe = SelinuxAuditRuntimeProbe(),
    private val contextValidityProbe: SelinuxContextValidityProbe = SelinuxContextValidityProbe(),
    private val contextValidityCarrierManager: SelinuxContextValidityCarrierManager =
        SelinuxContextValidityCarrierManager(context?.applicationContext),
) : DetectorScanner<SelinuxReport> {

    // The standalone APK runs as a regular installed app, unlike arbitrary SDK hosts.
    private val expectUntrustedApp = context?.let {
        it.packageName == "com.eltavine.duckdetector" &&
            it.applicationInfo.uid == android.os.Process.myUid() &&
            it.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM == 0 &&
            (Build.VERSION.SDK_INT < 26 || !it.packageManager.isInstantApp)
    } == true

    private val hideTimingProbe = SelinuxHideTimingNativeBridge()

    private val tiocstiBoundaryProbe = SelinuxTiocstiBoundaryNativeBridge()

    private val isolatedBoundaryManager = SelinuxIsolatedProbeManager(context?.applicationContext)

    override suspend fun scan(): SelinuxReport = withContext(Dispatchers.IO) {
        try {
            scanInternal()
        } catch (throwable: Throwable) {
            SelinuxReport.failed(throwable.message ?: "SELinux scan failed.")
        }
    }

    private suspend fun scanInternal(): SelinuxReport {
        val scan = ScanEpoch.current(SystemClock::elapsedRealtimeNanos)
        val methods = mutableListOf<SelinuxCheckResult>()

        val filesystemResult = checkSelinuxFilesystem()
        methods += filesystemResult
        val auditIntegrity = analyzeAuditIntegrity(auditRuntimeProbe)

        if (filesystemResult.status == FILESYSTEM_NOT_MOUNTED) {
            methods += XxksuFdReuseProbe.interpret(null)
            methods += XxksuAccessTailProbe.interpret(null)
            methods += XxksuContextNulProbe.interpret(null)
            methods += SocketContextProbe.interpret(null)
            methods += KsuTypesTimingProbe.interpret(null)
            methods += KsuTypesTimingProbe.interpret(null, SelinuxOracle.KSU_PROC_ATTR_TIMING)
            methods += SelinuxTiocstiBoundaryProbe.interpret(null, SelinuxMode.DISABLED, expectUntrustedApp)
            methods += SelinuxIsolatedBoundaryProbe.interpret(null, SelinuxMode.DISABLED)
            return SelinuxReport(
                stage = SelinuxStage.READY,
                mode = SelinuxMode.DISABLED,
                resolvedStatusLabel = SELINUX_DISABLED,
                filesystemMounted = false,
                paradoxDetected = false,
                methods = methods,
                processContext = null,
                contextType = null,
                policyAnalysis = null,
                auditIntegrity = auditIntegrity,
                androidVersion = Build.VERSION.RELEASE ?: "",
                apiLevel = Build.VERSION.SDK_INT,
            )
        }

        val sysfsResult = checkViaSysfs()
        methods += sysfsResult

        // Collect both boundary observations before any app_zygote carrier: a carrier start failure
        // can make ActivityManager stop every service of the package, including the isolated probe.
        val tiocstiSnapshot = tiocstiBoundaryProbe.collectSnapshot()
        val isolatedSnapshot = isolatedBoundaryManager.collectSnapshot()

        val getenforceResult = checkViaGetenforce()
        methods += getenforceResult

        val procAttrResult = checkViaProcAttr(expectUntrustedApp)
        methods += procAttrResult
        // Independent ordinary-app write timing channel, NOT the dedicated
        // app_zygote attr/current oracle. It never requires root privileges.
        methods += buildSelinuxHideTimingMethod(hideTimingProbe.collectSnapshot())

        val carrierSnapshot = contextValidityCarrierManager.collectSnapshot(scan)
        val carrierResult = contextValidityProbe.interpret(carrierSnapshot)
        val contextValidityResult = carrierResult
        methods += buildContextValidityMethod(contextValidityResult)
        val carrierUsable = carrierSnapshot.available && carrierSnapshot.carrierMatchesExpected &&
            carrierSnapshot.probeAttempted
        methods += XxksuFdReuseProbe.interpret(carrierSnapshot.xxksuFdReuseRaw.takeIf { carrierUsable })
        methods += XxksuAccessTailProbe.interpret(carrierSnapshot.xxksuAccessTailRaw.takeIf { carrierUsable })
        methods += XxksuContextNulProbe.interpret(carrierSnapshot.xxksuAccessTailRaw.takeIf { carrierUsable })
        methods += SocketContextProbe.interpret(carrierSnapshot.socketContextRaw.takeIf { carrierUsable })
        methods += KsuTypesTimingProbe.interpret(carrierSnapshot.ksuTimingBatchDifferencesNs.takeIf { carrierUsable })
        methods += KsuTypesTimingProbe.interpret(
            carrierSnapshot.ksuProcAttrTimingBatchDifferencesNs.takeIf { carrierUsable },
            SelinuxOracle.KSU_PROC_ATTR_TIMING,
        )
        methods += buildAppZygoteMountMethod(
            if (carrierUsable) carrierSnapshot.appZygoteMount
            else com.eltavine.duckdetector.capability.selinuxpolicy.data.AppZygoteMountSnapshot(
                failureReason = "Carrier snapshot not usable in this scan.",
            ),
            carrierFailed = carrierResult.carrierState ==
                com.eltavine.duckdetector.capability.selinuxpolicy.data.DedicatedCarrierState.FAILED,
        )
        methods += buildPolicyloadSeqnoMethod(contextValidityResult)
        methods += buildProcAttrCurrentMethod(carrierResult, EvidenceSource.DEDICATED_CARRIER)
        methods += buildAvcLookupMethod(carrierSnapshot.avcLookup)
        methods += buildStatusAbiMethod(carrierSnapshot.statusAbi)
        if (isAppZygoteParentTimingKernelEnabled()) {
            methods += buildAppZygoteTimingMethod(carrierSnapshot.avcLookup)
        }
        methods += buildDirtyPolicyMethods(carrierSnapshot)
        methods += buildDirtyPolicyAccessProtocolMethod(carrierSnapshot)
        methods += buildSidtabMethod(carrierSnapshot.sidtab)

        val statusResolution = determineStatusWithParadoxLogic(methods)
        methods += SelinuxTiocstiBoundaryProbe.interpret(
            tiocstiSnapshot,
            statusResolution.mode,
            expectUntrustedApp,
        )
        methods += SelinuxIsolatedBoundaryProbe.interpret(isolatedSnapshot, statusResolution.mode)
        val processContext = readProcessContext()
        val contextType = processContext?.split(":")?.getOrNull(2)
        val policyAnalysis = if (statusResolution.mode == SelinuxMode.ENFORCING) {
            analyzePolicy(processContext)
        } else {
            null
        }

        return SelinuxReport(
            stage = SelinuxStage.READY,
            mode = statusResolution.mode,
            resolvedStatusLabel = statusResolution.label,
            filesystemMounted = methods.any {
                it.method == METHOD_FILESYSTEM && (it.status == FILESYSTEM_ACTIVE || it.status == FILESYSTEM_MOUNTED)
            },
            paradoxDetected = statusResolution.paradoxDetected,
            methods = methods,
            processContext = processContext,
            contextType = contextType,
            policyAnalysis = policyAnalysis,
            auditIntegrity = auditIntegrity,
            androidVersion = Build.VERSION.RELEASE ?: "",
            apiLevel = Build.VERSION.SDK_INT,
        )
    }

    private fun readProcessContext(): String? {
        return try {
            val file = File(PROC_ATTR_PATH)
            if (file.exists() && file.canRead()) {
                file.readText().trim().replace("\u0000", "")
            } else {
                null
            }
        } catch (_: Exception) {
            null
        }
    }
}
