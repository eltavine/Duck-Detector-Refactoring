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

package com.eltavine.duckdetector.features.zygisk.data.startup

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import com.eltavine.duckdetector.features.zygisk.domain.StartupReadSample
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodResult
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignal
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalGroup
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadTrigger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

internal data class StartupReadServiceReply(
    val sample: StartupReadSample?,
    val error: String?,
    val earlyError: String?,
)

internal interface StartupReadServiceTransport {
    fun bind(serviceClass: Class<*>, connection: ServiceConnection): Boolean
    fun sendRequest(
        binder: IBinder,
        expectIsolated: Boolean,
        onReply: (StartupReadServiceReply) -> Unit,
    )
    fun unbind(connection: ServiceConnection)
}

private class AndroidStartupReadServiceTransport(
    private val context: Context,
) : StartupReadServiceTransport {
    override fun bind(serviceClass: Class<*>, connection: ServiceConnection): Boolean =
        context.bindService(
            Intent(context, serviceClass),
            connection,
            Context.BIND_AUTO_CREATE,
        )

    override fun sendRequest(
        binder: IBinder,
        expectIsolated: Boolean,
        onReply: (StartupReadServiceReply) -> Unit,
    ) {
        val replyMessenger = Messenger(Handler(Looper.getMainLooper()) { msg ->
            if (msg.what == BaseZygiskStartupReadService.MSG_REPLY) {
                val data = msg.data
                val isolated = data.getBoolean(BaseZygiskStartupReadService.KEY_ISOLATED, !expectIsolated)
                val error = data.getString(BaseZygiskStartupReadService.KEY_ERROR)
                val earlyError = data.getString(BaseZygiskStartupReadService.KEY_EARLY_ERROR)
                if (error == null && isolated == expectIsolated) {
                    onReply(
                        StartupReadServiceReply(
                            sample = StartupReadSample(
                                syscr = data.getLong(BaseZygiskStartupReadService.KEY_SYSCR, -1L),
                                rchar = data.getLong(BaseZygiskStartupReadService.KEY_RCHAR, -1L),
                                pid = data.getInt(BaseZygiskStartupReadService.KEY_PID, -1),
                                earlySyscr = data.getLong(BaseZygiskStartupReadService.KEY_EARLY_SYSCR, -1L),
                                earlyRchar = data.getLong(BaseZygiskStartupReadService.KEY_EARLY_RCHAR, -1L),
                                procfs = data.procfsSample(),
                            ),
                            error = null,
                            earlyError = earlyError,
                        ),
                    )
                } else {
                    onReply(
                        StartupReadServiceReply(
                            sample = null,
                            error = error ?: "isolated=$isolated",
                            earlyError = earlyError,
                        ),
                    )
                }
            }
            true
        })
        val req = Message.obtain(null, BaseZygiskStartupReadService.MSG_REQUEST).apply {
            replyTo = replyMessenger
        }
        Messenger(binder).send(req)
    }

    override fun unbind(connection: ServiceConnection) {
        context.unbindService(connection)
    }
}

internal class ZygiskStartupReadProbe internal constructor(
    private val transport: StartupReadServiceTransport,
    private val sdkInt: Int = Build.VERSION.SDK_INT,
    private val queryTimeoutMs: Long = DEFAULT_QUERY_TIMEOUT_MS,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    constructor(context: Context) : this(
        transport = AndroidStartupReadServiceTransport(context),
    )

    private sealed interface ServiceQueryOutcome {
        data class Success(
            val sample: StartupReadSample,
            val earlyError: String? = null,
        ) : ServiceQueryOutcome

        data class Failure(
            val reason: String,
            val earlyError: String? = null,
        ) : ServiceQueryOutcome
    }

    suspend fun collect(): ZygiskStartupReadObservation = withContext(ioDispatcher) {
        if (sdkInt < Build.VERSION_CODES.Q) {
            return@withContext ZygiskStartupReadObservation(
                state = ZygiskStartupReadState.UNSUPPORTED,
                detail = "App Zygote isolated controls require Android 10 (API 29) or higher.",
            )
        }
        val errors = mutableListOf<String>()
        val plain = listOfNotNull(
            queryService("plain1", ZygiskPlainIsoReadService1::class.java, true, errors),
            queryService("plain2", ZygiskPlainIsoReadService2::class.java, true, errors),
        )
        val appZygote = listOfNotNull(
            queryService("az1", ZygiskAppZygoteReadService1::class.java, true, errors),
            queryService("az2", ZygiskAppZygoteReadService2::class.java, true, errors),
        )
        val ordinary = listOfNotNull(
            queryService("ord1", ZygiskOrdinaryReadService1::class.java, false, errors),
            queryService("ord2", ZygiskOrdinaryReadService2::class.java, false, errors),
        )
        val observation = ZygiskStartupReadObservation.evaluate(
            plain = plain,
            appZygote = appZygote,
            ordinary = ordinary,
            requireOrdinary = true,
        )
        if (errors.isNotEmpty()) {
            observation.copy(detail = "${observation.detail} Errors: ${errors.joinToString("; ")}.")
        } else {
            observation
        }
    }

    private suspend fun queryService(
        label: String,
        serviceClass: Class<*>,
        expectIsolated: Boolean,
        errors: MutableList<String>,
    ): StartupReadSample? {
        val outcome = CompletableDeferred<ServiceQueryOutcome>()
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                if (service == null) {
                    outcome.complete(ServiceQueryOutcome.Failure("null binder"))
                    return
                }
                try {
                    transport.sendRequest(service, expectIsolated) { reply ->
                        if (reply.error == null && reply.sample != null) {
                            outcome.complete(
                                ServiceQueryOutcome.Success(
                                    sample = reply.sample,
                                    earlyError = reply.earlyError,
                                ),
                            )
                        } else {
                            outcome.complete(
                                ServiceQueryOutcome.Failure(
                                    reason = reply.error ?: "empty reply",
                                    earlyError = reply.earlyError,
                                ),
                            )
                        }
                    }
                } catch (failure: Exception) {
                    outcome.complete(ServiceQueryOutcome.Failure(failure.message ?: "send error"))
                }
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                outcome.complete(ServiceQueryOutcome.Failure("service disconnected"))
            }

            override fun onBindingDied(name: ComponentName?) {
                outcome.complete(ServiceQueryOutcome.Failure("binding died"))
            }

            override fun onNullBinding(name: ComponentName?) {
                outcome.complete(ServiceQueryOutcome.Failure("null binding"))
            }
        }

        val queryOutcome = withTimeoutOrNull(queryTimeoutMs) {
            try {
                val bound = transport.bind(serviceClass, conn)
                if (!bound) {
                    return@withTimeoutOrNull ServiceQueryOutcome.Failure("bindService returned false")
                }
                outcome.await()
            } catch (failure: Exception) {
                if (failure is CancellationException) throw failure
                ServiceQueryOutcome.Failure(failure.message ?: "bind error")
            } finally {
                runCatching { transport.unbind(conn) }
            }
        }

        return when (queryOutcome) {
            is ServiceQueryOutcome.Success -> {
                queryOutcome.earlyError?.let { errors += "$label early: $it" }
                queryOutcome.sample
            }
            is ServiceQueryOutcome.Failure -> {
                queryOutcome.earlyError?.let { errors += "$label early: $it" }
                errors += "$label: ${queryOutcome.reason}"
                null
            }
            null -> {
                errors += "$label: timeout"
                null
            }
        }
    }

    private companion object {
        const val DEFAULT_QUERY_TIMEOUT_MS = 3_000L
    }
}

internal fun ZygiskStartupReadObservation.methodResult(): ZygiskMethodResult = ZygiskMethodResult(
    method = ZygiskMethod.STARTUP_READ_DIFF,
    summary = when (state) {
        ZygiskStartupReadState.DETECTED -> when (trigger) {
            ZygiskStartupReadTrigger.ORDINARY_VS_ISOLATED_EARLY ->
                "Elevated (+${earlyDeltaReadRes} B early read)"
            else -> "Elevated (+$deltaSyscr reads)"
        }
        else -> state.label
    },
    outcome = when {
        strongDetected -> ZygiskMethodOutcome.DETECTED
        warningDetected -> ZygiskMethodOutcome.WARNING
        state == ZygiskStartupReadState.CLEAN -> ZygiskMethodOutcome.CLEAN
        else -> ZygiskMethodOutcome.SUPPORT
    },
    detail = detail.ifBlank {
        "Compares cold-start /proc/self/io counters across ordinary, plain isolated, and app_zygote isolated helpers."
    },
)

internal fun ZygiskStartupReadObservation.signalOrNull(): ZygiskSignal? {
    if (!detected) return null
    val isEarlyWarning = warningDetected
    val signalValue = if (isEarlyWarning) {
        "+$earlyDeltaSyscr early reads (+${earlyDeltaReadRes} B)"
    } else {
        "+$deltaSyscr reads (${"%.1f".format(syscrRatio)}x)"
    }
    return ZygiskSignal(
        id = "zygisk_startup_read_diff",
        label = if (isEarlyWarning) "Early startup read I/O difference" else "Startup read I/O anomaly",
        value = signalValue,
        group = ZygiskSignalGroup.CROSS_PROCESS,
        severity = if (isEarlyWarning) ZygiskSignalSeverity.WARNING else ZygiskSignalSeverity.DANGER,
        detail = detail,
        direct = !isEarlyWarning,
    )
}
