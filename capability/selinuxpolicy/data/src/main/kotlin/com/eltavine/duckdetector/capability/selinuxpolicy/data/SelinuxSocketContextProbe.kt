// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.capability.selinuxpolicy.data

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File

/** Existing privileged-policy candidates, plus KernelPatch; keys are the SELinux type names. */
public fun selinuxSocketContextTargets(): Map<String, String> =
    (RAW_CONTEXT_TARGETS + "u:r:kp:s0").associateBy { it.split(':')[2] }

internal data class SocketContextAttempt(val setupError: Int = 0, val result: Int = -1, val error: Int = 0)

internal interface SocketContextIo {
    fun context(): String
    fun uid(): Int
    fun pid(): Int
    fun enforcing(): Boolean
    fun attempt(context: String): SocketContextAttempt
}

/** Socket-only relabel requests; never writes process credentials or reuses libselinux's AVC socket. */
internal class SelinuxSocketContextProbe(private val io: SocketContextIo = SystemSocketContextIo) {
    fun collect(): String = buildString {
        appendLine("socket_context_schema=1")
        try {
            val initial = io.context()
            val uid = io.uid()
            val pid = io.pid()
            val enforcing = io.enforcing()
            appendLine("socket_context_pid=$pid uid=$uid carrier=$initial enforcing=${if (enforcing) 1 else 0}")
            if (uid < 10000 || pid <= 0 || !enforcing ||
                !Regex("u:r:app_zygote:s0(?::c[0-9]+(?:,c[0-9]+)*)?").matches(initial)
            ) return@buildString
            val controls = linkedMapOf(
                "malformed" to "duck-invalid-context",
                "absent" to "u:r:__duck_socket_absent__:s0",
                "stock" to "u:r:app_zygote:s0",
            )
            val targets = selinuxSocketContextTargets()
            repeat(3) { round ->
                val cases = controls.mapKeys { "pre_${it.key}" } + targets +
                    controls.mapKeys { "post_${it.key}" }
                for ((name, context) in cases) {
                    val trial = io.attempt(context)
                    appendLine("socket_case=$name round=$round setup_errno=${trial.setupError} result=${trial.result} errno=${trial.error}")
                    // Success could relabel this fresh socket, which is immediately closed. It is
                    // outside this refusal model and must not produce an integrity finding.
                    if (trial.setupError != 0 || trial.result != -1) return@buildString
                }
            }
            if (io.uid() == uid && io.pid() == pid && io.context() == initial && io.enforcing()) {
                appendLine("socket_context_complete=1 identity_unchanged=1")
            }
        } catch (_: Exception) {
            appendLine("socket_context_error=collection_failed")
        }
    }
}

private object SystemSocketContextIo : SocketContextIo {
    override fun context(): String = File("/proc/thread-self/attr/current").readText().trimEnd('\u0000', '\n')
    override fun uid(): Int = Os.getuid()
    override fun pid(): Int = Os.getpid()
    override fun enforcing(): Boolean = File("/sys/fs/selinux/enforce").readText().trim() == "1"

    override fun attempt(context: String): SocketContextAttempt {
        // NETLINK_SELINUX=7 from ACK include/uapi/linux/netlink.h. No bind, connect, send or receive.
        val fd = try {
            Os.socket(OsConstants.AF_NETLINK, OsConstants.SOCK_RAW or OsConstants.SOCK_CLOEXEC, 7)
        } catch (error: ErrnoException) {
            return SocketContextAttempt(setupError = error.errno, result = -2)
        }
        try {
            ParcelFileDescriptor.dup(fd).use { owned ->
                return try {
                    Os.setxattr("/proc/self/fd/${owned.fd}", "security.selinux",
                        (context + '\u0000').toByteArray(Charsets.UTF_8), 0)
                    SocketContextAttempt(result = 0)
                } catch (error: ErrnoException) {
                    SocketContextAttempt(error = error.errno)
                }
            }
        } finally {
            Os.close(fd)
        }
    }
}
