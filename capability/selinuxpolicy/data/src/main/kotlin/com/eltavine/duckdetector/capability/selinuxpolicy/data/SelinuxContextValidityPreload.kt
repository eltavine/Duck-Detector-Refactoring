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

package com.eltavine.duckdetector.capability.selinuxpolicy.data

import com.eltavine.duckdetector.core.platform.PlatformFailureName
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.SystemClock
import android.system.Os
import java.lang.reflect.Method

public class SelinuxContextValidityPreload {

    private val sidtabProbe = SelinuxSidtabProbe()
    private val bridge = SelinuxContextValidityBridge()
    private val statusPageProbe = SelinuxStatusPageProbe()
    private val statusAbiProbe = SelinuxStatusAbiProbe()
    private val procAttrCurrentProbe = SelinuxProcAttrCurrentProbe()
    private val avcLookupProbe = SelinuxAvcLookupProbe()
    private val policyloadSeqnoProbe = SelinuxPolicyloadSeqnoProbe()
    private val dirtySepolicyRawProbe = SelinuxDirtySepolicyRawProbe()
    private val appZygoteMountPermissionProbe = AppZygoteMountPermissionProbe()

    /**
     * Captures the carrier evidence in the app zygote. [trace] is called before each step, so an
     * app zygote that is killed partway through still leaves a record of the step it had reached.
     */
    public fun preload(
        appInfo: ApplicationInfo,
        trace: (step: String) -> Unit = {},
        beforeCollection: () -> Unit,
    ): Unit = preload(
        appInfo = appInfo,
        versionCode = 0L,
        buildRevision = "unknown",
        trace = trace,
        beforeCollection = beforeCollection,
    )

    /** The host build metadata must be captured with the same preload as the evidence payload. */
    public fun preload(
        appInfo: ApplicationInfo,
        versionCode: Long,
        buildRevision: String,
        trace: (step: String) -> Unit = {},
        beforeCollection: () -> Unit,
    ) {
        val preloadStartedNanos = SystemClock.elapsedRealtimeNanos()
        // Kept outside the try: a finished experiment's kernel side effects outlive a later failure.
        var sidtab = SelinuxSidtabSnapshot()
        var statusAbi = SelinuxStatusAbiSnapshot()
        var procAttrResults: List<SelinuxProcAttrCurrentResult>? = null
        var avcLookup = SelinuxAvcLookupSnapshot()
        var dirtySepolicyRaw = SelinuxDirtySepolicyRawSnapshot()
        var appZygoteMount = AppZygoteMountSnapshot()
        val payload = try {
            beforeCollection()
            val currentUid = Os.getuid()
            trace("selinux: app zygote mount permission observations")
            appZygoteMount = if (currentUid == appInfo.uid) {
                runCatching { appZygoteMountPermissionProbe.inspect() }.getOrElse {
                    AppZygoteMountSnapshot(
                        attempted = true,
                        failureReason = "App Zygote mount observation failed: ${PlatformFailureName.of(it)}",
                    )
                }
            } else {
                AppZygoteMountSnapshot(failureReason = "App Zygote carrier UID mismatch")
            }
            // Before anything that lets libselinux map the status page: on a kernel that breaks that
            // node, the first access check kills this carrier.
            trace("selinux: status page probe")
            val statusPage = statusPageProbe.inspect()
            val accessCheckBlockReason = statusPage.accessCheckBlockReason
            // The conformance requests only mmap and mprotect the node in a disposable child and
            // never dereference a granted mapping, so they stay safe before the access checks.
            trace("selinux: status mmap ABI probe")
            statusAbi = statusAbiProbe.inspect()
            // Direct I/O, isolated from libselinux and from any identity change in its child.
            trace("selinux: SID-table experiment")
            sidtab = if (currentUid == appInfo.uid) sidtabProbe.inspect() else SelinuxSidtabSnapshot(
                collection = SelinuxSidtabCollection.UNSUPPORTED,
                failureReason = "Carrier UID does not match the application UID.",
            )
            val baseSnapshot = collectBaseSnapshot(currentUid, appInfo.uid, accessCheckBlockReason, trace)
                .copy(sidtab = sidtab, statusAbi = statusAbi)
            var dirtyPolicyTraced = false
            val snapshot = SelinuxContextValidityAugmentation.augmentPreloadSnapshot(
                baseSnapshot = baseSnapshot,
                currentUid = currentUid,
                appUid = appInfo.uid,
                isUserBuild = Build.TYPE == "user",
                accessCheckBlockReason = accessCheckBlockReason,
                inspectProcAttrCurrent = {
                    trace("selinux: controlled proc attr current child")
                    procAttrCurrentProbe.inspect().also { procAttrResults = it }
                },
                inspectAvcLookup = {
                    trace("selinux: app zygote AVC lookup child")
                    avcLookupProbe.inspect(trace).also {
                        avcLookup = it
                        trace("selinux: AVC lookup state=${it.state} step=${it.step} errno=${it.errno} rounds=${it.rounds}")
                        val parent = it.parentTiming
                        trace("selinux: attr timing child pid=${it.pid} cpu=${it.cpu} " +
                            "pairs=${it.pairs} migrated=${it.cpuMigrations} " +
                            "delta=${it.medianDeltaNs.takeIf { _ -> it.timingMediansAvailable } ?: "N/A"}; " +
                            "parent pid=${parent.pid} cpu=${parent.cpu} pairs=${parent.pairs} " +
                            "migrated=${parent.migrations} delta=${parent.medianDeltaNs ?: "N/A"} " +
                            "complete=${parent.complete} errno=${parent.error}")
                    }
                },
                inspectPolicyloadSeqno = {
                    trace("selinux: policyload seqno")
                    policyloadSeqnoProbe.inspect(statusPage)
                },
                checkAccess = { source, target, targetClass, permission ->
                    if (!dirtyPolicyTraced) {
                        dirtyPolicyTraced = true
                        trace("selinux: java dirty policy checks")
                    }
                    checkSelinuxAccess(source, target, targetClass, permission)
                },
            )
            trace("selinux: direct raw access rule replay")
            val withRaw = collectDirtySepolicyRawSafely(snapshot.copy(
                appZygoteMount = appZygoteMount.copy(
                    carrierVerified = currentUid == appInfo.uid &&
                        snapshot.carrierMatchesExpected &&
                        snapshot.pidContextMatchesCurrent == true &&
                        snapshot.procSelfContextMatchesCurrent == true,
                ),
            )) {
                dirtySepolicyRawProbe.inspect(
                    snapshot, Build.TYPE == "user",
                    statusHeader = (statusPage as? SelinuxStatusPageResult.Intact)?.header,
                )
            }
            dirtySepolicyRaw = withRaw.dirtySepolicyRaw
            trace("selinux: raw access state=${dirtySepolicyRaw.state} transactions=${dirtySepolicyRaw.observations.size}")
            val withTiming = if (currentUid == appInfo.uid && withRaw.available && withRaw.carrierMatchesExpected) {
                trace("selinux: KSU raw context timing")
                val contextTiming = SelinuxRawAccess.measureKsuContextTiming()
                trace("selinux: KSU setprocattr timing")
                val procAttrTiming = SelinuxRawAccess.measureKsuContextTiming(procAttr = true)
                withRaw.copy(
                    ksuTimingBatchDifferencesNs = contextTiming,
                    ksuProcAttrTimingBatchDifferencesNs = procAttrTiming,
                )
            } else withRaw
            // Do not disturb the legacy timing order: this separate, untimed
            // same-FD experiment runs after the existing oracles, in the parent.
            val withFdReuse = if (currentUid == appInfo.uid &&
                withTiming.available && withTiming.carrierMatchesExpected
            ) {
                trace("selinux: xxksu same-FD transaction state")
                withTiming.copy(xxksuFdReuseRaw = SelinuxRawAccess.probeXxksuFdReuse())
            } else withTiming
            // Independent scanner/parser mismatch; the original timing and
            // same-FD experiments have already completed at this point.
            val withAccessTail = if (currentUid == appInfo.uid &&
                withFdReuse.available && withFdReuse.carrierMatchesExpected
            ) {
                trace("selinux: xxksu SELinuxFS access ignored fourth field")
                withFdReuse.copy(xxksuAccessTailRaw = SelinuxRawAccess.probeXxksuAccessTail())
            } else withFdReuse
            trace("selinux: controlled Netlink socket context recognition")
            val withSocketContext = withAccessTail.copy(
                socketContextRaw = SelinuxSocketContextProbe().collect(),
            )
            SelinuxContextValidityPayloadCodec.encode(withSocketContext)
        } catch (throwable: Throwable) {
            fallbackPayload(
                throwable.message ?: "SELinux app zygote preload failed.",
                sidtab,
                statusAbi,
                procAttrResults,
                avcLookup,
                dirtySepolicyRaw,
                appZygoteMount,
            )
        } finally {
            // The access checks above leave libselinux's AVC netlink socket open. Before Android 12,
            // AppZygoteInit does not exempt what doPreload opened, so the next fork of this app zygote
            // would abort on it: frameworks/base core/jni/fd_utils.cpp accepts only named AF_UNIX
            // sockets ("Unable to get socket name").
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
                SelinuxContextValidityBridge.closeProcessLocalAvc()
            }
        }
        SelinuxContextValidityBridge.setPreloadedRawData(
            SelinuxCarrierProvenanceCodec.attach(
                payload,
                SelinuxCarrierProvenance(
                    preloadPid = Os.getpid(),
                    appUid = appInfo.uid,
                    startedNanos = preloadStartedNanos,
                    apkPath = appInfo.sourceDir.orEmpty(),
                    splitPaths = appInfo.splitSourceDirs?.toList().orEmpty(),
                    versionCode = versionCode,
                    payloadSchemaVersion = SelinuxCarrierBuildMetadata.CURRENT_PAYLOAD_SCHEMA_VERSION,
                    buildRevision = buildRevision.ifBlank { "unknown" },
                ),
            ),
        )
    }

    private fun collectBaseSnapshot(
        currentUid: Int,
        appUid: Int,
        accessCheckBlockReason: String?,
        trace: (step: String) -> Unit,
    ): SelinuxContextValiditySnapshot {
        if (currentUid != appUid) {
            return fallbackSnapshot("UID mismatch: $currentUid != app uid $appUid.")
        }
        val allowAccessChecks = accessCheckBlockReason == null
        trace("selinux: native context oracle")
        val nativeSnapshot = collectNativeCarrierSnapshot(allowAccessChecks)
        trace("selinux: java carrier checks")
        val javaCarrierSnapshot = collectJavaCarrierSnapshot(currentUid, appUid, allowAccessChecks)
        val merged = SelinuxContextValidityAugmentation.mergeCarrierSelfCheckSnapshot(
            nativeSnapshot = nativeSnapshot,
            javaCarrierSnapshot = javaCarrierSnapshot,
        )
        accessCheckBlockReason ?: return merged
        return merged.copy(notes = merged.notes + "Dyntransition self-check: $accessCheckBlockReason")
    }

    private fun collectNativeCarrierSnapshot(allowAccessChecks: Boolean): SelinuxContextValiditySnapshot {
        if (!SelinuxContextValidityBridge.isNativeLibraryLoaded) {
            return SelinuxContextValiditySnapshot(
                failureReason = "duckdetector native library unavailable from preload carrier.",
            )
        }
        return runCatching {
            bridge.parse(SelinuxContextValidityBridge.nativeCollectContextValiditySnapshot(allowAccessChecks))
        }.getOrElse { throwable ->
            SelinuxContextValiditySnapshot(
                failureReason = throwable.message ?: "Dedicated native app_zygote oracle failed.",
            )
        }
    }

    private fun checkSelinuxAccess(
        source: String,
        target: String,
        targetClass: String,
        permission: String,
    ): Boolean? {
        return runCatching {
            val selinuxClass = Class.forName("android.os.SELinux")
            val method = resolveCheckSelinuxAccessMethod(selinuxClass)
            method.invoke(null, source, target, targetClass, permission) as? Boolean
        }.getOrNull()
    }

    private fun collectJavaCarrierSnapshot(
        currentUid: Int,
        appUid: Int,
        allowAccessChecks: Boolean,
    ): SelinuxContextValiditySnapshot {
        if (currentUid != appUid) {
            return fallbackSnapshot("UID mismatch: $currentUid != app uid $appUid.")
        }
        val selinuxClass = runCatching { Class.forName("android.os.SELinux") }.getOrNull()
            ?: return SelinuxContextValiditySnapshot(
                failureReason = "android.os.SELinux unavailable from preload carrier.",
            )
        val carrierContext = invokeSelinuxStringNoArgs(selinuxClass, "getContext")
        val pidContext = invokeSelinuxStringIntArg(selinuxClass, "getPidContext", Os.getpid())
        val procSelfContext = invokeSelinuxStringStringArg(selinuxClass, "getFileContext", "/proc/self")
        val selinuxEnabled = invokeSelinuxBoolean(selinuxClass, "isSELinuxEnabled")
        val selinuxEnforced = invokeSelinuxBoolean(selinuxClass, "isSELinuxEnforced")
        val dyntransitionCheckPassed = if (allowAccessChecks) {
            checkSelinuxAccess(
                APP_ZYGOTE_PREFIX,
                ISOLATED_APP_CONTEXT,
                "process",
                "dyntransition",
            )
        } else {
            null
        }
        return SelinuxContextValiditySnapshot(
            available = !carrierContext.isNullOrBlank(),
            carrierContext = carrierContext,
            carrierMatchesExpected = carrierContext?.startsWith(APP_ZYGOTE_PREFIX) == true,
            selinuxEnabled = selinuxEnabled,
            selinuxEnforced = selinuxEnforced,
            pidContextMatchesCurrent = if (carrierContext != null && pidContext != null) pidContext == carrierContext else null,
            procSelfContextMatchesCurrent = if (carrierContext != null && procSelfContext != null) procSelfContext == carrierContext else null,
            dyntransitionCheckPassed = dyntransitionCheckPassed,
        )
    }

    private fun invokeSelinuxBoolean(
        selinuxClass: Class<*>,
        methodName: String,
    ): Boolean? {
        return runCatching {
            selinuxClass.getMethod(methodName).invoke(null) as? Boolean
        }.getOrNull()
    }

    private fun invokeSelinuxStringNoArgs(
        selinuxClass: Class<*>,
        methodName: String,
    ): String? {
        return runCatching {
            selinuxClass.getMethod(methodName).invoke(null) as? String
        }.getOrNull()
    }

    private fun invokeSelinuxStringIntArg(
        selinuxClass: Class<*>,
        methodName: String,
        value: Int,
    ): String? {
        return runCatching {
            selinuxClass.getMethod(methodName, Int::class.javaPrimitiveType).invoke(null, value) as? String
        }.getOrNull()
    }

    private fun invokeSelinuxStringStringArg(
        selinuxClass: Class<*>,
        methodName: String,
        value: String,
    ): String? {
        return runCatching {
            selinuxClass.getMethod(methodName, String::class.java).invoke(null, value) as? String
        }.getOrNull()
    }

    private fun resolveCheckSelinuxAccessMethod(selinuxClass: Class<*>): Method {
        return selinuxClass.getMethod(
            "checkSELinuxAccess",
            String::class.java,
            String::class.java,
            String::class.java,
            String::class.java,
        )
    }

    internal fun fallbackPayload(
        reason: String,
        sidtab: SelinuxSidtabSnapshot = SelinuxSidtabSnapshot(),
        statusAbi: SelinuxStatusAbiSnapshot = SelinuxStatusAbiSnapshot(),
        procAttrResults: List<SelinuxProcAttrCurrentResult>? = null,
        avcLookup: SelinuxAvcLookupSnapshot = SelinuxAvcLookupSnapshot(),
        dirtySepolicyRaw: SelinuxDirtySepolicyRawSnapshot = SelinuxDirtySepolicyRawSnapshot(),
        appZygoteMount: AppZygoteMountSnapshot = AppZygoteMountSnapshot(),
    ): String {
        return SelinuxContextValidityPayloadCodec.encode(fallbackSnapshot(reason).copy(
            sidtab = sidtab,
            statusAbi = statusAbi,
            procAttrCurrentProbeAttempted = procAttrResults != null,
            procAttrCurrentResults = procAttrResults.orEmpty(),
            avcLookup = avcLookup,
            dirtySepolicyRaw = dirtySepolicyRaw,
            appZygoteMount = appZygoteMount,
        ))
    }

    private fun fallbackSnapshot(reason: String): SelinuxContextValiditySnapshot {
        return SelinuxContextValiditySnapshot(
            dirtyPolicyQueryMethod = DIRTY_POLICY_QUERY_METHOD,
            dirtyPolicyFailureReason = reason,
            dirtyPolicyNotes = listOf(FALLBACK_NOTE),
            policyloadSeqnoState = SelinuxPolicyloadSeqnoState.UNAVAILABLE.name,
            policyloadSeqnoFailureReason = reason,
            policyloadSeqnoNotes = listOf(FALLBACK_NOTE),
            failureReason = reason,
            notes = listOf(FALLBACK_NOTE),
        )
    }
}

private const val FALLBACK_NOTE = "Kotlin preload fallback produced a parseable SELinux snapshot."
