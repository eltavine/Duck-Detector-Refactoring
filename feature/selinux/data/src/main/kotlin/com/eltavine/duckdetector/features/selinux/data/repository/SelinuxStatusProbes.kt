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

import com.eltavine.duckdetector.core.platform.PathState
import com.eltavine.duckdetector.core.platform.PathStat
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey as K
import com.eltavine.duckdetector.features.selinux.data.text.argNested
import com.eltavine.duckdetector.features.selinux.data.text.argRaw
import com.eltavine.duckdetector.features.selinux.data.text.uiMsg
import com.eltavine.duckdetector.features.selinux.data.text.uiRaw
import java.io.File
import java.util.concurrent.TimeUnit

internal fun checkSelinuxFilesystem(): SelinuxCheckResult {
    return try {
        // AOSP lets every domain search selinuxfs and getattr its files (system/sepolicy
        // private/domain.te), so a stat that fails for another reason means this process may not look.
        when (PathStat.of(SELINUX_MOUNT_PATH)) {
            PathState.ABSENT -> SelinuxCheckResult(
                method = METHOD_FILESYSTEM,
                status = FILESYSTEM_NOT_MOUNTED,
                statusCopy = uiMsg(K.STATUS_FILESYSTEM_NOT_MOUNTED),
                isSecure = false,
                permissionDenied = false,
                details = "/sys/fs/selinux does not exist",
                detailCopy = listOf(uiMsg(K.DETAIL_FILESYSTEM_ABSENT, argRaw(SELINUX_MOUNT_PATH))),
            )

            PathState.NOT_OBSERVABLE -> SelinuxCheckResult(
                method = METHOD_FILESYSTEM,
                status = FILESYSTEM_NOT_OBSERVABLE,
                statusCopy = uiMsg(K.STATUS_FILESYSTEM_NOT_OBSERVABLE),
                isSecure = null,
                permissionDenied = false,
                details = "/sys/fs/selinux could not be examined from this process",
                detailCopy = listOf(uiMsg(K.DETAIL_FILESYSTEM_NOT_OBSERVABLE, argRaw(SELINUX_MOUNT_PATH))),
            )

            PathState.PRESENT -> selinuxNodesResult()
        }
    } catch (throwable: Throwable) {
        SelinuxCheckResult(
            method = METHOD_FILESYSTEM,
            status = "Error",
            statusCopy = uiMsg(K.STATUS_ERROR),
            isSecure = null,
            permissionDenied = false,
            details = throwable.message ?: "Filesystem check failed",
            detailCopy = listOf(
                throwable.message?.let(::uiRaw) ?: uiMsg(K.DETAIL_FILESYSTEM_CHECK_FAILED),
            ),
        )
    }
}

private fun selinuxNodesResult(): SelinuxCheckResult {
    val policy = File(SELINUX_POLICY_PATH)
    val enforce = File(SELINUX_STATUS_PATH)
    return when {
        policy.exists() && enforce.exists() -> SelinuxCheckResult(
            method = METHOD_FILESYSTEM,
            status = FILESYSTEM_ACTIVE,
            statusCopy = uiMsg(K.STATUS_FILESYSTEM_ACTIVE),
            isSecure = true,
            permissionDenied = false,
            details = "SELinux filesystem mounted with policy nodes",
            detailCopy = listOf(uiMsg(K.DETAIL_FILESYSTEM_ACTIVE_NODES)),
        )

        else -> SelinuxCheckResult(
            method = METHOD_FILESYSTEM,
            status = FILESYSTEM_MOUNTED,
            statusCopy = uiMsg(K.STATUS_FILESYSTEM_MOUNTED),
            isSecure = true,
            permissionDenied = false,
            details = "SELinux filesystem present",
            detailCopy = listOf(uiMsg(K.DETAIL_FILESYSTEM_PRESENT)),
        )
    }
}

internal fun checkViaSysfs(): SelinuxCheckResult {
    return try {
        val enforceFile = File(SELINUX_STATUS_PATH)
        when {
            enforceFile.exists() && enforceFile.canRead() -> {
                when (enforceFile.readText().trim()) {
                    "1" -> SelinuxCheckResult(
                        method = METHOD_SYSFS,
                        status = SELINUX_ENFORCING,
                        statusCopy = uiMsg(K.STATUS_ENFORCING),
                        isSecure = true,
                        permissionDenied = false,
                        details = "/sys/fs/selinux/enforce = 1",
                        detailCopy = listOf(
                            uiMsg(K.DETAIL_SYSFS_ENFORCE_VALUE, argRaw(SELINUX_STATUS_PATH), argRaw("1")),
                        ),
                        readsEnforcing = true,
                    )

                    "0" -> SelinuxCheckResult(
                        method = METHOD_SYSFS,
                        status = SELINUX_PERMISSIVE,
                        statusCopy = uiMsg(K.STATUS_PERMISSIVE),
                        isSecure = false,
                        permissionDenied = false,
                        details = "/sys/fs/selinux/enforce = 0",
                        detailCopy = listOf(
                            uiMsg(K.DETAIL_SYSFS_ENFORCE_VALUE, argRaw(SELINUX_STATUS_PATH), argRaw("0")),
                        ),
                    )

                    else -> SelinuxCheckResult(
                        method = METHOD_SYSFS,
                        status = "Unknown",
                        statusCopy = uiMsg(K.STATUS_UNKNOWN),
                        isSecure = null,
                        permissionDenied = false,
                        details = "Unexpected sysfs value",
                        detailCopy = listOf(uiMsg(K.DETAIL_SYSFS_UNEXPECTED_VALUE)),
                    )
                }
            }

            enforceFile.exists() && !enforceFile.canRead() -> SelinuxCheckResult(
                method = METHOD_SYSFS,
                status = BLOCKED_ENFORCING,
                statusCopy = uiMsg(K.STATUS_BLOCKED_ENFORCING),
                isSecure = true,
                permissionDenied = true,
                details = "enforce file present but unreadable",
                detailCopy = listOf(uiMsg(K.DETAIL_SYSFS_ENFORCE_UNREADABLE)),
            )

            else -> SelinuxCheckResult(
                method = METHOD_SYSFS,
                status = "Not found",
                statusCopy = uiMsg(K.STATUS_NOT_FOUND),
                isSecure = null,
                permissionDenied = false,
                details = "enforce file does not exist",
                detailCopy = listOf(uiMsg(K.DETAIL_SYSFS_ENFORCE_ABSENT)),
            )
        }
    } catch (securityException: SecurityException) {
        SelinuxCheckResult(
            method = METHOD_SYSFS,
            status = BLOCKED_ENFORCING,
            statusCopy = uiMsg(K.STATUS_BLOCKED_ENFORCING),
            isSecure = true,
            permissionDenied = true,
            details = "Access blocked by SELinux policy",
            detailCopy = listOf(uiMsg(K.DETAIL_ACCESS_BLOCKED_BY_POLICY)),
        )
    } catch (throwable: Throwable) {
        if (throwable.message.isPermissionDenied()) {
            SelinuxCheckResult(
                method = METHOD_SYSFS,
                status = BLOCKED_ENFORCING,
                statusCopy = uiMsg(K.STATUS_BLOCKED_ENFORCING),
                isSecure = true,
                permissionDenied = true,
                details = "Access blocked by SELinux policy",
                detailCopy = listOf(uiMsg(K.DETAIL_ACCESS_BLOCKED_BY_POLICY)),
            )
        } else {
            SelinuxCheckResult(
                method = METHOD_SYSFS,
                status = "Error",
                statusCopy = uiMsg(K.STATUS_ERROR),
                isSecure = null,
                permissionDenied = false,
                details = throwable.message ?: "sysfs check failed",
                detailCopy = listOf(
                    throwable.message?.let(::uiRaw) ?: uiMsg(K.DETAIL_SYSFS_CHECK_FAILED),
                ),
            )
        }
    }
}

internal fun checkViaGetenforce(): SelinuxCheckResult {
    var process: Process? = null
    return try {
        process = ProcessBuilder("getenforce")
            .redirectErrorStream(false)
            .start()

        val stdout = process.inputStream.bufferedReader().use { it.readText().trim() }
        val stderr = process.errorStream.bufferedReader().use { it.readText().trim() }
        val completed = process.waitFor(PROCESS_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        if (!completed) {
            process.destroyForcibly()
            return SelinuxCheckResult(
                method = METHOD_GETENFORCE,
                status = "Timeout",
                statusCopy = uiMsg(K.STATUS_TIMEOUT),
                isSecure = null,
                permissionDenied = false,
                details = "Command timed out after ${PROCESS_TIMEOUT_SECONDS}s",
                detailCopy = listOf(uiMsg(K.DETAIL_GETENFORCE_TIMEOUT, argRaw(PROCESS_TIMEOUT_SECONDS.toString()))),
            )
        }

        when {
            stdout.equals(SELINUX_ENFORCING, ignoreCase = true) -> SelinuxCheckResult(
                method = METHOD_GETENFORCE,
                status = SELINUX_ENFORCING,
                statusCopy = uiMsg(K.STATUS_ENFORCING),
                isSecure = true,
                permissionDenied = false,
                details = "Command returned Enforcing",
                detailCopy = listOf(
                    uiMsg(K.DETAIL_COMMAND_RETURNED, argNested(uiMsg(K.STATUS_ENFORCING))),
                ),
                readsEnforcing = true,
            )

            stdout.equals(SELINUX_PERMISSIVE, ignoreCase = true) -> SelinuxCheckResult(
                method = METHOD_GETENFORCE,
                status = SELINUX_PERMISSIVE,
                statusCopy = uiMsg(K.STATUS_PERMISSIVE),
                isSecure = false,
                permissionDenied = false,
                details = "Command returned Permissive",
                detailCopy = listOf(
                    uiMsg(K.DETAIL_COMMAND_RETURNED, argNested(uiMsg(K.STATUS_PERMISSIVE))),
                ),
            )

            stdout.equals(SELINUX_DISABLED, ignoreCase = true) -> SelinuxCheckResult(
                method = METHOD_GETENFORCE,
                status = SELINUX_DISABLED,
                statusCopy = uiMsg(K.STATUS_DISABLED),
                isSecure = false,
                permissionDenied = false,
                details = "Command returned Disabled",
                detailCopy = listOf(
                    uiMsg(K.DETAIL_COMMAND_RETURNED, argNested(uiMsg(K.STATUS_DISABLED))),
                ),
            )

            stderr.isPermissionDenied() -> SelinuxCheckResult(
                method = METHOD_GETENFORCE,
                status = BLOCKED_ENFORCING,
                statusCopy = uiMsg(K.STATUS_BLOCKED_ENFORCING),
                isSecure = true,
                permissionDenied = true,
                details = "Command blocked by SELinux policy",
                detailCopy = listOf(uiMsg(K.DETAIL_COMMAND_BLOCKED)),
            )

            stderr.isNotBlank() -> SelinuxCheckResult(
                method = METHOD_GETENFORCE,
                status = "Error",
                statusCopy = uiMsg(K.STATUS_ERROR),
                isSecure = null,
                permissionDenied = false,
                details = "stderr: $stderr",
                detailCopy = listOf(uiMsg(K.DETAIL_COMMAND_STDERR, argRaw(stderr))),
            )

            stdout.isBlank() -> SelinuxCheckResult(
                method = METHOD_GETENFORCE,
                status = "No output",
                statusCopy = uiMsg(K.STATUS_NO_OUTPUT),
                isSecure = null,
                permissionDenied = false,
                details = "Command returned empty",
                detailCopy = listOf(uiMsg(K.DETAIL_COMMAND_EMPTY)),
            )

            else -> SelinuxCheckResult(
                method = METHOD_GETENFORCE,
                status = "Unknown",
                statusCopy = uiMsg(K.STATUS_UNKNOWN),
                isSecure = null,
                permissionDenied = false,
                details = "Unexpected: $stdout",
                detailCopy = listOf(uiMsg(K.DETAIL_COMMAND_UNEXPECTED, argRaw(stdout))),
            )
        }
    } catch (throwable: Throwable) {
        if (throwable.message.isPermissionDenied()) {
            SelinuxCheckResult(
                method = METHOD_GETENFORCE,
                status = BLOCKED_ENFORCING,
                statusCopy = uiMsg(K.STATUS_BLOCKED_ENFORCING),
                isSecure = true,
                permissionDenied = true,
                details = "Execution blocked by SELinux",
                detailCopy = listOf(uiMsg(K.DETAIL_EXECUTION_BLOCKED)),
            )
        } else {
            SelinuxCheckResult(
                method = METHOD_GETENFORCE,
                status = "Failed",
                statusCopy = uiMsg(K.STATUS_FAILED),
                isSecure = null,
                permissionDenied = false,
                details = throwable.message ?: "getenforce failed",
                detailCopy = listOf(
                    throwable.message?.let(::uiRaw) ?: uiMsg(K.DETAIL_GETENFORCE_FAILED),
                ),
            )
        }
    } finally {
        process?.destroy()
    }
}

private fun String?.isPermissionDenied(): Boolean {
    return this?.contains("Permission denied", ignoreCase = true) == true ||
            this?.contains("EACCES", ignoreCase = true) == true
}

private const val PROCESS_TIMEOUT_SECONDS = 5L

internal const val SELINUX_ENFORCING = "Enforcing"

internal const val SELINUX_PERMISSIVE = "Permissive"

internal const val SELINUX_DISABLED = "Disabled"

private const val BLOCKED_ENFORCING = "Blocked (Enforcing)"

internal const val METHOD_FILESYSTEM = "filesystem"

private const val METHOD_SYSFS = "sysfs"

private const val METHOD_GETENFORCE = "getenforce"

internal const val METHOD_PROC_ATTR = "proc/self/attr"

internal val ENFORCE_NODE_METHODS = setOf(METHOD_SYSFS, METHOD_GETENFORCE)

internal const val PROC_ATTR_LABELED = "Labeled"

internal const val FILESYSTEM_NOT_MOUNTED = "Not mounted"

internal const val FILESYSTEM_NOT_OBSERVABLE = "Not observable"

internal const val FILESYSTEM_ACTIVE = "Active"

internal const val FILESYSTEM_MOUNTED = "Mounted"

private const val SELINUX_STATUS_PATH = "/sys/fs/selinux/enforce"

private const val SELINUX_MOUNT_PATH = "/sys/fs/selinux"

private const val SELINUX_POLICY_PATH = "/sys/fs/selinux/policy"

internal const val PROC_ATTR_PATH = "/proc/self/attr/current"
