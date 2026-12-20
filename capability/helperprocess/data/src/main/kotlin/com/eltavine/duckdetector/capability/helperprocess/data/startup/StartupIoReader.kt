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

package com.eltavine.duckdetector.capability.helperprocess.data.startup

import android.os.Process
import android.system.Os
import android.system.OsConstants
import java.io.FileDescriptor

internal fun parseStartupIo(text: String): StartupIoCounters {
    fun counter(key: String): Long {
        val value = text.lineSequence().singleOrNull { it.startsWith("$key:") }
            ?.substringAfter(':')?.trim()
        require(!value.isNullOrBlank() && value.all { it in '0'..'9' }) { "Invalid or missing $key" }
        return requireNotNull(value.toLongOrNull()) { "Overflow in $key" }
    }
    fun optional(key: String): Long? = try {
        counter(key)
    } catch (_: IllegalArgumentException) {
        null
    }
    return StartupIoCounters(counter("syscr"), counter("syscw"), optional("rchar"), optional("wchar"))
}

// Only called after verifying the disposable service process. ACK task_dump_owner
// makes the 0400 proc entry root-owned for a non-dumpable app. Restore before read.
internal fun readStartupIo(): StartupIoCounters {
    val flags = OsConstants.O_RDONLY or OsConstants.O_CLOEXEC
    val buffer = ByteArray(1024)
    val original = Os.prctl(OsConstants.PR_GET_DUMPABLE, 0, 0, 0, 0)
    val fd: FileDescriptor = if (original == 0) {
        Os.prctl(OsConstants.PR_SET_DUMPABLE, 1, 0, 0, 0)
        try {
            Os.open("/proc/self/io", flags, 0)
        } finally {
            try {
                Os.prctl(OsConstants.PR_SET_DUMPABLE, 0, 0, 0, 0)
            } catch (failure: Exception) {
                // Never keep a helper alive after a failed restoration.
                Process.killProcess(Process.myPid())
                throw failure
            }
        }
    } else {
        Os.open("/proc/self/io", flags, 0)
    }
    val count = try {
        Os.read(fd, buffer, 0, buffer.size)
    } finally {
        Os.close(fd)
    }
    check(count in 1 until buffer.size && buffer[count - 1] == '\n'.code.toByte()) { "Incomplete /proc/self/io" }
    return parseStartupIo(String(buffer, 0, count, Charsets.US_ASCII))
}
