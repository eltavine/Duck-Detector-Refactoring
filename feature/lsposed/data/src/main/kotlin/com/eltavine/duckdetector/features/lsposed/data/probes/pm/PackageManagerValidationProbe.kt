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

package com.eltavine.duckdetector.features.lsposed.data.probes.pm

import android.Manifest
import android.app.PendingIntent
import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerObservation
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerStage
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.OverlappingFileLockException
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.asCoroutineDispatcher

/**
 * Commits an unsigned manifest-only archive and classifies the PackageInstaller result.
 * Stock rejects it with STATUS_FAILURE_INVALID(4); a hooked validation chain reaches user
 * action (-1). SecurityException and setup failures remain unavailable.
 */
open class PackageManagerValidationProbe(
    private val context: Context,
    private val callbackTimeoutMillis: Long = CALLBACK_TIMEOUT_MS,
    private val totalTimeoutMillis: Long = TOTAL_TIMEOUT_MS,
) {
    private val worker = PackageManagerProbeWorker(PROBE_DISPATCHER, PROBE_IN_FLIGHT)

    open suspend fun observe(): LSPosedPackageManagerObservation {
        val appContext = context.applicationContext
        val apiLevel = Build.VERSION.SDK_INT
        val legacyHostGate = apiLevel in Build.VERSION_CODES.Q until Build.VERSION_CODES.S
        val unsupported = PackageManagerProbeHostPolicy.unsupportedReason(
            apiLevel = apiLevel,
            hasInstallPrivilege = legacyHostGate && hasInstallPrivilege(appContext),
            isDeviceOwner = legacyHostGate && isDeviceOwner(appContext),
            isProfileOwner = legacyHostGate && isProfileOwner(appContext),
        )
        if (unsupported != null) return PackageManagerProbePolicy.unsupported(unsupported)
        return worker.run(totalTimeoutMillis) { expiry -> runLockedProbe(appContext, expiry) }
    }

    private suspend fun runLockedProbe(
        appContext: Context,
        expiry: PackageManagerProbeExpiry,
    ): LSPosedPackageManagerObservation {
        val channel = try {
            expiry.enter(LSPosedPackageManagerStage.LOCK)
            FileOutputStream(File(appContext.filesDir, LOCK_FILE), true).channel
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (security: SecurityException) {
            return PackageManagerProbePolicy.fromSecurityException(
                LSPosedPackageManagerStage.LOCK,
                security.message,
            )
        } catch (io: IOException) {
            return PackageManagerProbePolicy.unavailable(io.message, LSPosedPackageManagerStage.LOCK)
        }
        return channel.use {
            val lock = try {
                it.tryLock()
            } catch (_: OverlappingFileLockException) {
                null
            } catch (io: IOException) {
                return PackageManagerProbePolicy.unavailable(io.message, LSPosedPackageManagerStage.LOCK)
            } ?: return PackageManagerProbePolicy.unavailable(
                "Another Package Manager probe is already running.",
                LSPosedPackageManagerStage.LOCK,
            )
            lock.use { runProbe(appContext, expiry) }
        }
    }

    private suspend fun runProbe(
        appContext: Context,
        expiry: PackageManagerProbeExpiry,
    ): LSPosedPackageManagerObservation {
        expiry.enter(LSPosedPackageManagerStage.ARCHIVE)
        val archive = try {
            File.createTempFile("lsposed-pm-probe-", ".apk", appContext.cacheDir)
        } catch (security: SecurityException) {
            return PackageManagerProbePolicy.fromSecurityException(
                LSPosedPackageManagerStage.ARCHIVE,
                security.message,
            )
        } catch (io: IOException) {
            return PackageManagerProbePolicy.unavailable(io.message, LSPosedPackageManagerStage.ARCHIVE)
        } catch (failure: Exception) {
            return PackageManagerProbePolicy.unavailable(
                failure.message,
                LSPosedPackageManagerStage.ARCHIVE,
            )
        }
        return try {
            PackageManagerProbeArchive.writeManifestOnly(File(appContext.packageCodePath), archive)
            commitSession(appContext, archive, expiry)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (security: SecurityException) {
            PackageManagerProbePolicy.fromSecurityException(expiry.currentStage(), security.message)
        } catch (io: IOException) {
            PackageManagerProbePolicy.unavailable(io.message, expiry.currentStage())
        } catch (failure: Exception) {
            PackageManagerProbePolicy.unavailable(failure.message, expiry.currentStage())
        } finally {
            runCatching { archive.delete() }
        }
    }

    private suspend fun commitSession(
        appContext: Context,
        archive: File,
        expiry: PackageManagerProbeExpiry,
    ): LSPosedPackageManagerObservation {
        expiry.enter(LSPosedPackageManagerStage.CREATE_SESSION)
        val installer = appContext.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(appContext.packageName)
            setSize(archive.length())
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
            }
        }
        val sessionId = try {
            installer.createSession(params)
        } catch (security: SecurityException) {
            return PackageManagerProbePolicy.fromSecurityException(
                LSPosedPackageManagerStage.CREATE_SESSION,
                security.message,
            )
        } catch (io: IOException) {
            return PackageManagerProbePolicy.unavailable(
                io.message,
                LSPosedPackageManagerStage.CREATE_SESSION,
            )
        } catch (failure: Exception) {
            return PackageManagerProbePolicy.unavailable(
                failure.message,
                LSPosedPackageManagerStage.CREATE_SESSION,
            )
        }
        if (expiry.isExpired()) {
            runCatching { installer.abandonSession(sessionId) }
            expiry.checkActive()
        }

        val action = "${appContext.packageName}.LSPOSED_PM_PROBE.${UUID.randomUUID()}"
        var registered = false
        var pending: PendingIntent? = null
        lateinit var receiver: BroadcastReceiver
        val waiter = PackageManagerProbeCallbackWaiter(
            timeoutMillis = callbackTimeoutMillis,
            start = { onResult ->
                expiry.enter(LSPosedPackageManagerStage.CALLBACK_SETUP)
                receiver = object : BroadcastReceiver() {
                    override fun onReceive(context: Context, intent: Intent) {
                        if (intent.action != action) return
                        val extras = intent.extras ?: return
                        if (extras.getInt(PackageInstaller.EXTRA_SESSION_ID, -1) != sessionId) return
                        val status = if (extras.containsKey(PackageInstaller.EXTRA_STATUS)) {
                            extras.getInt(PackageInstaller.EXTRA_STATUS)
                        } else {
                            null
                        }
                        val legacyKey = "android.content.pm.extra.LEGACY_STATUS"
                        val legacyStatus = if (extras.containsKey(legacyKey)) {
                            extras.getInt(legacyKey)
                        } else {
                            null
                        }
                        onResult(
                            PackageManagerProbePolicy.fromCallback(
                                status = status,
                                legacyStatus = legacyStatus,
                                statusMessage = extras.getString(PackageInstaller.EXTRA_STATUS_MESSAGE),
                            ),
                        )
                    }
                }
                val filter = IntentFilter(action)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    appContext.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
                } else {
                    appContext.registerReceiver(receiver, filter)
                }
                registered = true
                val pendingFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ONE_SHOT
                } else {
                    PendingIntent.FLAG_ONE_SHOT
                }
                pending = PendingIntent.getBroadcast(
                    appContext,
                    sessionId,
                    Intent(action).setPackage(appContext.packageName),
                    pendingFlags,
                )
                expiry.checkActive()
                expiry.enter(LSPosedPackageManagerStage.OPEN_SESSION)
                installer.openSession(sessionId).use { session ->
                    expiry.enter(LSPosedPackageManagerStage.WRITE)
                    session.openWrite("base.apk", 0L, archive.length()).use { output ->
                        archive.inputStream().use { input -> input.copyTo(output) }
                        session.fsync(output)
                    }
                    expiry.checkActive()
                    expiry.enter(LSPosedPackageManagerStage.COMMIT)
                    session.commit(pending!!.intentSender)
                }
                expiry.enter(LSPosedPackageManagerStage.AWAIT_CALLBACK)
            },
            cleanup = {
                runCatching { installer.abandonSession(sessionId) }
                pending?.cancel()
                if (registered) runCatching { appContext.unregisterReceiver(receiver) }
            },
            timeoutStage = LSPosedPackageManagerStage.AWAIT_CALLBACK,
        )
        return try {
            waiter.await()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (security: SecurityException) {
            PackageManagerProbePolicy.fromSecurityException(expiry.currentStage(), security.message)
        } catch (io: IOException) {
            PackageManagerProbePolicy.unavailable(io.message, expiry.currentStage())
        } catch (failure: Exception) {
            PackageManagerProbePolicy.unavailable(failure.message, expiry.currentStage())
        }
    }

    private fun hasInstallPrivilege(context: Context): Boolean {
        val permissions = listOf(
            Manifest.permission.INSTALL_PACKAGES,
            "android.permission.INSTALL_SELF_UPDATES",
            "android.permission.INSTALL_PACKAGE_UPDATES",
        )
        return permissions.any {
            context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
        }
    }

    private fun isDeviceOwner(context: Context): Boolean = ownerCheck(context) {
        it.isDeviceOwnerApp(context.packageName)
    }

    private fun isProfileOwner(context: Context): Boolean = ownerCheck(context) {
        it.isProfileOwnerApp(context.packageName)
    }

    private fun ownerCheck(
        context: Context,
        query: (DevicePolicyManager) -> Boolean,
    ): Boolean = runCatching {
        val manager = context.getSystemService(DevicePolicyManager::class.java) ?: return@runCatching true
        query(manager)
    }.getOrDefault(true)

    private companion object {
        const val CALLBACK_TIMEOUT_MS = 4_000L
        const val TOTAL_TIMEOUT_MS = 8_000L
        const val LOCK_FILE = "lsposed-pm-probe.lock"

        private fun daemonDispatcher(name: String) =
            Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, name).apply { isDaemon = true }
            }.asCoroutineDispatcher()

        private val PROBE_DISPATCHER = daemonDispatcher("lsposed-pm-probe")
        private val PROBE_IN_FLIGHT = AtomicBoolean(false)
    }
}
