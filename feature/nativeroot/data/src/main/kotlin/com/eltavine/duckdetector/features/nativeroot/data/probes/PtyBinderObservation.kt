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

package com.eltavine.duckdetector.features.nativeroot.data.probes

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import android.content.Context
import android.os.Build
import android.os.DeadObjectException
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import com.eltavine.duckdetector.core.native.DuckDetectorNativeLibrary
import com.eltavine.duckdetector.core.platform.BoundedBinderCall
import com.eltavine.duckdetector.core.platform.HiddenServiceManager
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFinding
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingKind
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingSeverity
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootLegacyPtyOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootGroup
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText
import java.io.File
import java.io.RandomAccessFile
import java.util.concurrent.atomic.AtomicReference

/** Controlled FD transfer using the caller's own PTY and a read-only package query. */
object PtyBinderObservation {
    private const val SHELL_COMMAND = 0x5f434d44
    private const val MAX_OUTPUT = 16 * 1024
    private val worker = BoundedBinderCall<NativeRootFinding>({ reason ->
        unavailable(reason, DomainCopyText.Literal(reason))
    })
    // NativeTest's sFoundPermissionLoophole is sticky. A worker may complete
    // after its caller's deadline; retain the actual positive separately.
    private val lastPositive = AtomicReference<NativeRootFinding?>(null)
    private external fun nativeOpenPty(): IntArray?

    fun run(context: Context?): NativeRootFinding {
        if (context == null || Build.VERSION.SDK_INT !in 33..37 || !DuckDetectorNativeLibrary.isLoaded) {
            return unavailable(
                "App context, supported Android or native library unavailable",
                DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_APP_UNAVAILABLE),
            )
        }
        val observation = worker.run { expired ->
            val binder = HiddenServiceManager.getService("package").getOrNull()
                ?: return@run unavailable(
                    "Package service unavailable", DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_NO_SERVICE),
                )
            val control = regularControl(context, binder, expired)
                ?: return@run unavailable(
                    "Ordinary FD control did not return the caller's package path",
                    DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_CONTROL_PATH),
                )
            if (expired()) return@run unavailable(
                "Deadline exceeded before PTY transfer", DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_DEADLINE_TRANSFER),
            )
            val fds = nativeOpenPty() ?: return@run unavailable(
                "Fresh app-labelled PTY not available", DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_NO_PTY),
            )
            ParcelFileDescriptor.adoptFd(fds[0]).use { master ->
                ParcelFileDescriptor.adoptFd(fds[1]).use { slave ->
                    var transactionStarted = false
                    try {
                        val handled = transact(binder, context.packageName, slave, slave, expired,
                            readReplyException = false, onTransactionStarted = { transactionStarted = true })
                        if (handled == null) return@run unavailable(
                            "PTY deadline exceeded before transaction",
                            DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_DEADLINE_BEFORE_TX),
                        )
                        if (!handled) {
                            return@run rememberPositive(
                                "NativeTest PTY Binder transaction returned without DeadObjectException, even though transact was unhandled.",
                                DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_UNHANDLED),
                            )
                        }
                    } catch (_: DeadObjectException) {
                        if (!transactionStarted) return@run unavailable(
                            "PTY parcel preparation failed", DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_PREP_FAILED),
                        )
                        val repeated = if (expired()) null else regularControl(context, binder, expired)
                        return@run classify(control, null, repeated, true)
                    } catch (_: Exception) {
                        if (!transactionStarted) return@run unavailable(
                            "PTY parcel preparation failed", DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_PREP_FAILED),
                        )
                        // NativeTest treats every non-DeadObjectException outcome as a
                        // positive; keep this branch distinct from the expected denial.
                        return@run rememberPositive(
                            "NativeTest PTY Binder returned an exception other than DeadObjectException.",
                            DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_OTHER_EXCEPTION),
                        )
                    }
                    // The original predicate is decided by the transaction.
                    // Publish before optional output processing, even on a deadline.
                    val positive = rememberPositive(
                        "NativeTest PTY Binder transaction returned without DeadObjectException.",
                        DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_NO_DEAD_OBJECT),
                    )
                    val bytes = ByteArray(MAX_OUTPUT)
                    var used = 0
                    while (used < bytes.size && !expired()) {
                        val count = try {
                            Os.read(master.fileDescriptor, bytes, used, bytes.size - used)
                        } catch (e: ErrnoException) {
                            // Once transact returned, a local PTY read error
                            // cannot turn NativeTest's positive into unavailable.
                            break
                        }
                        if (count <= 0) break
                        used += count
                    }
                    // The Binder call already returned without DeadObjectException.
                    // NativeTest marks that as positive regardless of whether the
                    // diagnostic PTY output is complete or readable.
                    if (used == bytes.size || expired()) return@run positive
                    classify(control, String(bytes, 0, used, Charsets.UTF_8), null, false)
                        .also { if (it.severity == NativeRootFindingSeverity.DANGER) lastPositive.set(it) }
                }
            }
        }
        return retainPositive(observation, lastPositive.get())
    }

    private fun rememberPositive(detail: String, detailCopy: UiText): NativeRootFinding =
        result("Detected", detail, NativeRootFindingSeverity.DANGER, detailCopy).also(lastPositive::set)

    internal fun retainPositive(current: NativeRootFinding, historical: NativeRootFinding?): NativeRootFinding {
        if (current.severity == NativeRootFindingSeverity.DANGER ||
            historical?.severity != NativeRootFindingSeverity.DANGER) return current
        val retainedCopy = NativeRootFindingCopy(
            label = historical.copy?.label ?: DomainCopyText.Message(NativeRootCopyId.FINDING_APP_PTY),
            value = historical.copy?.value,
            detail = DomainCopyText.Message(
                NativeRootCopyId.PTY_DETAIL_RETAINED,
                DomainCopyArg.Nested(historical.copy?.detail ?: DomainCopyText.Literal(historical.detail)),
                DomainCopyArg.Nested(
                    current.copy?.value ?: DomainCopyText.Message(
                        when (current.value) {
                            "Detected" -> NativeRootCopyId.VALUE_DETECTED
                            "Rejected" -> NativeRootCopyId.PTY_VALUE_REJECTED
                            else -> NativeRootCopyId.VALUE_UNAVAILABLE
                        },
                    ),
                ),
                DomainCopyArg.Nested(current.copy?.detail ?: DomainCopyText.Literal(current.detail)),
            ),
        )
        return historical.copy(detail = historical.detail +
            " Retained process-lifetime positive; current observation: " + current.value +
            " (" + current.detail + ").", copy = retainedCopy)
    }

    private fun transact(binder: IBinder, pkg: String, input: ParcelFileDescriptor, output: ParcelFileDescriptor,
                         expired: () -> Boolean, readReplyException: Boolean = true,
                         onTransactionStarted: () -> Unit = {}): Boolean? {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        try {
            data.writeFileDescriptor(input.fileDescriptor)
            data.writeFileDescriptor(output.fileDescriptor)
            data.writeFileDescriptor(output.fileDescriptor)
            data.writeStringArray(arrayOf("path", pkg))
            data.writeStrongBinder(null)
            data.writeStrongBinder(null)
            if (expired()) return null
            onTransactionStarted()
            val handled = binder.transact(SHELL_COMMAND, data, reply, 0)
            // NativeTest examines the exception from transact itself, not the
            // contents of the reply Parcel. Only the regular FD control needs
            // to decode the reply to verify successful command execution.
            if (handled && readReplyException) reply.readException()
            return handled
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    private fun regularControl(context: Context, binder: IBinder, expired: () -> Boolean): String? {
        if (expired()) return null
        val file = File.createTempFile("duck-pty-control-", ".txt", context.cacheDir)
        try {
            RandomAccessFile(file, "r").use { reader ->
                ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_WRITE_ONLY).use { output ->
                    if (!file.delete()) return null
                    ParcelFileDescriptor.open(File("/dev/null"), ParcelFileDescriptor.MODE_READ_ONLY).use { input ->
                        if (transact(binder, context.packageName, input, output, expired) != true) return null
                    }
                    val size = reader.length()
                    if (size <= 0 || size >= MAX_OUTPUT) return null
                    val bytes = ByteArray(size.toInt())
                    reader.readFully(bytes)
                    val result = String(bytes, Charsets.UTF_8)
                    return result.takeIf { packageLines(it).isNotEmpty() }
                }
            }
        } finally {
            file.delete()
        }
    }

    private fun packageLines(output: String): Set<String> = output.lineSequence()
        .map { it.trim() }.filter { it.startsWith("package:/") && it.endsWith(".apk") }.toSet()

    internal fun classify(control: String, candidate: String?, repeated: String?, rejected: Boolean): NativeRootFinding {
        val expected = packageLines(control)
        if (expected.isEmpty()) return unavailable(
            "Invalid regular FD control", DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_INVALID_CONTROL),
        )
        if (candidate != null) {
            val matched = packageLines(candidate) == expected
            return result(
                "Detected",
                if (matched) "Package service returned the same package paths through the app PTY; NativeTest permission-loophole predicate matched."
                else "PTY Binder transaction returned without DeadObjectException; NativeTest treats this as a permission-loophole positive, even though the package output was not verified.",
                NativeRootFindingSeverity.DANGER,
                if (matched) DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_PATHS_MATCH)
                else DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_UNVERIFIED_OUTPUT),
            )
        }
        if (rejected && repeated != null && packageLines(repeated) == expected) return result(
            "Rejected", "PTY transfer failed while regular FD controls succeeded before and after. This does not identify a specific SELinux denial.", NativeRootFindingSeverity.INFO,
            DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_REJECTED),
        )
        return unavailable(
            "PTY transfer response or repeated control was inconclusive",
            DomainCopyText.Message(NativeRootCopyId.PTY_DETAIL_INCONCLUSIVE),
        )
    }

    private fun unavailable(detail: String, detailCopy: UiText) =
        result("Unavailable", detail, NativeRootFindingSeverity.INFO, detailCopy)
    private fun result(
        value: String,
        detail: String,
        severity: NativeRootFindingSeverity,
        detailCopy: UiText,
    ) = NativeRootFinding(
        id = "legacy_pty_binder", kind = NativeRootFindingKind.APP_PTY, label = "App PTY Binder transfer", value = value, detail = detail,
        group = NativeRootGroup.SYSCALL, severity = severity,
        copy = NativeRootFindingCopy(
            label = DomainCopyText.Message(NativeRootCopyId.FINDING_APP_PTY),
            value = DomainCopyText.Message(when (value) {
                "Detected" -> NativeRootCopyId.VALUE_DETECTED
                "Rejected" -> NativeRootCopyId.PTY_VALUE_REJECTED
                else -> NativeRootCopyId.VALUE_UNAVAILABLE
            }),
            detail = detailCopy,
        ),
        legacyPtyOutcome = when (value) {
            "Detected" -> NativeRootLegacyPtyOutcome.DETECTED
            "Unavailable" -> NativeRootLegacyPtyOutcome.UNAVAILABLE
            else -> NativeRootLegacyPtyOutcome.NONE
        },
    )
}
