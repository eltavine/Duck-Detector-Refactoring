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

package com.eltavine.duckdetector.features.dangerousapps.data.probes

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.os.Build
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageInstallerProbeReport
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageInstallerProbeState
import java.util.UUID
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull

internal const val PACKAGE_INSTALLER_PROBE_MIN_API = 34
private const val CALLBACK_TIMEOUT_MS = 3_000L
private const val TOTAL_BUDGET_MS = 20_000L
private const val LEGACY_STATUS_KEY = "android.content.pm.extra.LEGACY_STATUS"
private const val MISSING_BASE_PACKAGE_MESSAGE = "Missing existing base package"
private const val STAGED_INVALID_CONTENT = "not an apk"

internal data class PackageInstallerProbeSignature(
    val status: Int,
    val legacyStatus: Int?,
    val missingExistingBasePackage: Boolean,
)

internal sealed interface PackageInstallerProbeCall {
    data class Callback(val signature: PackageInstallerProbeSignature) : PackageInstallerProbeCall
    data object Timeout : PackageInstallerProbeCall
    data object MissingExtras : PackageInstallerProbeCall
    data class Failure(val detail: String) : PackageInstallerProbeCall
}

internal data class PackageInstallerProbeOutcome(
    val report: PackageInstallerProbeReport,
    val detectedPackages: List<String>,
    val issue: String? = null,
)

class PackageInstallerExistenceProbe internal constructor(
    private val probePackage: suspend (String) -> PackageInstallerProbeCall,
    private val sdkInt: Int,
    private val selfPackageName: String,
    private val randomPackageName: () -> String = {
        "com.eltavine.probe.p" + UUID.randomUUID().toString().replace("-", "")
    },
    private val elapsedRealtimeMs: () -> Long = { System.nanoTime() / 1_000_000L },
    private val budgetMs: Long = TOTAL_BUDGET_MS,
) {
    constructor(context: Context) : this(
        probePackage = AndroidPackageInstallerSessionProbe(context.applicationContext)::probe,
        sdkInt = Build.VERSION.SDK_INT,
        selfPackageName = context.packageName,
    )

    internal suspend fun run(targets: List<String>): PackageInstallerProbeOutcome {
        val uniqueTargets = targets.distinct()
        if (sdkInt < PACKAGE_INSTALLER_PROBE_MIN_API) {
            return PackageInstallerProbeOutcome(
                report = PackageInstallerProbeReport(
                    state = PackageInstallerProbeState.UNSUPPORTED,
                    totalTargets = uniqueTargets.size,
                ),
                detectedPackages = emptyList(),
            )
        }
        val startedAt = elapsedRealtimeMs()
        return try {
            val absentA = probePackage(randomPackageName())
            currentCoroutineContext().ensureActive()
            val absentB = probePackage(randomPackageName())
            currentCoroutineContext().ensureActive()
            val baseline = when {
                absentA is PackageInstallerProbeCall.Callback &&
                    absentB is PackageInstallerProbeCall.Callback &&
                    absentA.signature == absentB.signature -> absentA.signature
                else -> null
            } ?: return controlMismatch(
                uniqueTargets.size,
                "Two random absent package controls did not return the same signature.",
            )

            val positive = probePackage(selfPackageName)
            currentCoroutineContext().ensureActive()
            if (positive !is PackageInstallerProbeCall.Callback ||
                positive.signature == baseline
            ) {
                return controlMismatch(
                    uniqueTargets.size,
                    "The caller package control did not differ from the absent baseline.",
                )
            }

            val detected = mutableListOf<String>()
            var evaluated = 0
            var failed = 0
            var partial = false
            for (target in uniqueTargets) {
                currentCoroutineContext().ensureActive()
                if (elapsedRealtimeMs() - startedAt > budgetMs) {
                    partial = true
                    break
                }
                when (val call = probePackage(target)) {
                    is PackageInstallerProbeCall.Callback -> {
                        evaluated++
                        if (call.signature != baseline) detected += target
                    }

                    else -> {
                        failed++
                        partial = true
                    }
                }
            }
            val state = if (partial || evaluated < uniqueTargets.size) {
                PackageInstallerProbeState.PARTIAL
            } else {
                PackageInstallerProbeState.AVAILABLE
            }
            val report = PackageInstallerProbeReport(
                state = state,
                evaluatedTargets = evaluated,
                totalTargets = uniqueTargets.size,
                failedTargets = failed,
            )
            PackageInstallerProbeOutcome(
                report = report,
                detectedPackages = detected,
                issue = if (state == PackageInstallerProbeState.PARTIAL) {
                    "PackageInstaller session probe evaluated $evaluated/${uniqueTargets.size} targets; failed or skipped targets were not treated as absent."
                } else {
                    null
                },
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Throwable) {
            PackageInstallerProbeOutcome(
                report = PackageInstallerProbeReport(
                    state = PackageInstallerProbeState.UNAVAILABLE,
                    totalTargets = uniqueTargets.size,
                ),
                detectedPackages = emptyList(),
                issue = "PackageInstaller session probe unavailable: ${failure.message ?: "unexpected failure"}",
            )
        }
    }

    private fun controlMismatch(totalTargets: Int, detail: String): PackageInstallerProbeOutcome =
        PackageInstallerProbeOutcome(
            report = PackageInstallerProbeReport(
                state = PackageInstallerProbeState.CONTROL_MISMATCH,
                totalTargets = totalTargets,
            ),
            detectedPackages = emptyList(),
            issue = "$detail Blacklist targets were not evaluated.",
        )
}

private class AndroidPackageInstallerSessionProbe(private val context: Context) {

    suspend fun probe(packageName: String): PackageInstallerProbeCall {
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(
            PackageInstaller.SessionParams.MODE_INHERIT_EXISTING,
        ).apply {
            setAppPackageName(packageName)
        }
        val action = "${context.packageName}.PM_SIDECHANNEL.${UUID.randomUUID()}"
        val result = CompletableDeferred<Intent>()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(receiverContext: Context?, intent: Intent?) {
                if (intent != null && intent.action == action) {
                    result.complete(intent)
                }
            }
        }

        var sessionId = -1
        var pending: PendingIntent? = null
        var session: PackageInstaller.Session? = null
        var registered = false
        return try {
            sessionId = installer.createSession(params)
            val filter = IntentFilter(action)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                context.registerReceiver(receiver, filter)
            }
            registered = true

            val pendingFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ONE_SHOT
            } else {
                PendingIntent.FLAG_ONE_SHOT
            }
            val createdPending = PendingIntent.getBroadcast(
                context,
                sessionId,
                Intent(action).setPackage(context.packageName),
                pendingFlags,
            )
            pending = createdPending
            val opened = installer.openSession(sessionId)
            session = opened
            val invalidApk = STAGED_INVALID_CONTENT.toByteArray()
            opened.openWrite("base.apk", 0L, invalidApk.size.toLong()).use { out ->
                out.write(invalidApk)
                opened.fsync(out)
            }
            opened.commit(createdPending.intentSender)
            val callback = withTimeoutOrNull(CALLBACK_TIMEOUT_MS) { result.await() }
                ?: return PackageInstallerProbeCall.Timeout
            parseCallback(callback)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Throwable) {
            PackageInstallerProbeCall.Failure(failure.message ?: "unexpected failure")
        } finally {
            if (sessionId >= 0) {
                runCatching { installer.abandonSession(sessionId) }
            }
            runCatching { session?.close() }
            runCatching { pending?.cancel() }
            if (registered) {
                runCatching { context.unregisterReceiver(receiver) }
            }
        }
    }

    private fun parseCallback(intent: Intent): PackageInstallerProbeCall {
        val extras = intent.extras ?: return PackageInstallerProbeCall.MissingExtras
        val status = extras.getInt(PackageInstaller.EXTRA_STATUS, Int.MIN_VALUE)
        val legacyStatus = if (extras.containsKey(LEGACY_STATUS_KEY)) {
            extras.getInt(LEGACY_STATUS_KEY)
        } else {
            null
        }
        val message = extras.getString(PackageInstaller.EXTRA_STATUS_MESSAGE)
        return PackageInstallerProbeCall.Callback(
            PackageInstallerProbeSignature(
                status = status,
                legacyStatus = legacyStatus,
                missingExistingBasePackage = message?.contains(MISSING_BASE_PACKAGE_MESSAGE) == true,
            ),
        )
    }
}
