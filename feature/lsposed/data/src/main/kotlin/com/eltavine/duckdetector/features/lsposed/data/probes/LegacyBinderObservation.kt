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

package com.eltavine.duckdetector.features.lsposed.data.probes

import android.content.Context
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import com.eltavine.duckdetector.core.platform.HiddenServiceManager
import com.eltavine.duckdetector.core.platform.BoundedBinderCall
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedText
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedSignalCopy
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText
import java.io.File
import java.io.RandomAccessFile

internal data class LegacyBinderObservation(
    val summary: String,
    val detail: String,
    val outcome: LSPosedMethodOutcome = LSPosedMethodOutcome.SUPPORT,
    val signals: List<LSPosedSignal> = emptyList(),
    val coverageLimited: Boolean = false,
        val summaryCopy: LSPosedText? = null,
        val detailCopy: LSPosedText? = null,
)

private fun unavailable(reason: String) = LegacyBinderObservation(
    "Unavailable",
    reason,
    coverageLimited = true,
    summaryCopy = lsposedText(LSPosedCopyKey.VALUE_UNAVAILABLE),
    detailCopy = lsposedLiteral(reason),
)

/** NativeTest FindSystemServer: a single read-only package path command with missing argument.
 * AOSP PackageManagerShellCommand.runPath/getNextArgRequired is caught by BasicShellCommandHandler.exec.
 * Use a private regular file, not the original unbounded blocking pipe. No PTY or remote mutation. */
internal object LegacySystemServerProbe {
    private val worker = BoundedBinderCall(::unavailable)
    private const val SHELL_COMMAND = 0x5f434d44
    private const val MAX_OUTPUT = 16 * 1024

    fun run(context: Context): LegacyBinderObservation {
        // Android 13–16 source audit; Android 17 is gated by the same exact runtime error control.
        if (Build.VERSION.SDK_INT !in 33..37) return LegacyBinderObservation(
            "Unsupported", "Package shell observation enabled for Android 13–17; expected response required",
            summaryCopy = lsposedText(LSPosedCopyKey.SM_UNSUPPORTED),
            detailCopy = lsposedLiteral("Package shell observation enabled for Android 13–17; expected response required"),
        )
        return worker.run { expired ->
            val binder = HiddenServiceManager.getService("package").getOrNull()
                ?: return@run unavailable("Package service unavailable")
            val file = File.createTempFile("duck-package-shell-", ".txt", context.cacheDir)
            try {
                RandomAccessFile(file, "r").use { output ->
                    ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_WRITE_ONLY).use { fd ->
                        // Keep only the two opened descriptors; no persistent diagnostic file.
                        if (!file.delete()) return@run unavailable("Cannot unlink temporary output")
                        ParcelFileDescriptor.open(File("/dev/null"), ParcelFileDescriptor.MODE_READ_ONLY).use { input ->
                            val data = Parcel.obtain()
                            val reply = Parcel.obtain()
                            try {
                                data.writeFileDescriptor(input.fileDescriptor)
                                data.writeFileDescriptor(fd.fileDescriptor)
                                data.writeFileDescriptor(fd.fileDescriptor)
                                data.writeStringArray(arrayOf("path"))
                                data.writeStrongBinder(null)
                                data.writeStrongBinder(null)
                                if (expired()) return@run unavailable("Binder deadline exceeded before transaction")
                                if (!binder.transact(SHELL_COMMAND, data, reply, 0)) {
                                    return@run unavailable("Shell transaction not handled")
                                }
                                reply.readException()
                            } finally {
                                data.recycle()
                                reply.recycle()
                            }
                        }
                    }
                    val size = output.length()
                    if (size <= 0 || size > MAX_OUTPUT) return@run unavailable("Empty or oversized shell output")
                    val bytes = ByteArray(size.toInt())
                    output.readFully(bytes)
                    interpret(String(bytes, Charsets.UTF_8))
                }
            } finally {
                file.delete()
            }
        }
    }

    internal fun interpret(output: String): LegacyBinderObservation {
        // NativeTest checks received Binder output for the markers directly.
        val token = listOf("LSPHooker", "kr328.magic").firstOrNull { output.contains(it) }
        if (token != null) {
            return LegacyBinderObservation("Hook fingerprint", "Server output contains $token",
                LSPosedMethodOutcome.DETECTED,
                listOf(LSPosedSignal("legacy_system_server_hook", LSPosedProbe.BINDER,
                    "Package shell hook fingerprint", token, LSPosedSignalGroup.BINDER,
                    LSPosedSignalSeverity.DANGER, "NativeTest FindSystemServer: captured Binder reply contains $token",
                    copy = LSPosedSignalCopy(
                        label = lsposedText(LSPosedCopyKey.SL_PACKAGE_SHELL_FINGERPRINT),
                        value = lsposedLiteral(token),
                        detail = lsposedText(
                            LSPosedCopyKey.SD_SYSTEM_SERVER_HOOK,
                            lsposedLiteral(token),
                        ),
                    ))),
                summaryCopy = lsposedText(LSPosedCopyKey.SM_HOOK_FINGERPRINT),
                detailCopy = lsposedText(LSPosedCopyKey.SD_SYSTEM_SERVER_HOOK, lsposedLiteral(token)),
            )
        }
        val expected = output.contains("Argument expected after \"path\"") &&
            output.contains("PackageManagerShellCommand")
        return if (expected) {
            LegacyBinderObservation("Clean", "Expected server argument error, no legacy hook fingerprint",
                LSPosedMethodOutcome.CLEAN,
                summaryCopy = lsposedText(LSPosedCopyKey.VALUE_CLEAN),
                detailCopy = lsposedLiteral("Expected server argument error, no legacy hook fingerprint"))
        } else {
            unavailable("Expected read-only argument error was not returned; negative cannot be verified")
        }
    }
}

internal object LegacyBinderTimingProbe {
    fun run(): LegacyBinderObservation = NativeTestBinderTransactionProbe.run()
}
