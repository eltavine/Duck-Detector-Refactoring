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

package com.eltavine.duckdetector.features.sui.data.repository

import com.eltavine.duckdetector.core.platform.PlatformFailureName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Process
import android.system.Os
import android.system.ErrnoException
import android.system.OsConstants
import java.io.File
import java.io.InputStream
import kotlin.coroutines.cancellation.CancellationException

/**
 * Additional read-only carriers suggested by the Sui leak review.
 *
 * Every positive must contain a Sui-specific token, not merely a generic
 * Magisk/Zygisk/ADB/KernelSU trace. None of these methods runs a privileged
 * command or learns a shell directory name from outside the app.
 */
internal object ExtendedCollector {
    private const val LIMIT = 1024 * 1024

    fun isSpecificRuntimePath(path: String): Boolean = SuiArtifactProbes.isSpecificPath(path)

    internal fun mapsPath(line: String): String? {
        val fields = line.trimStart().split(Regex("""\s+"""), limit = 6)
        if (fields.size != 6 || !fields[0].matches(Regex("[0-9a-f]+-[0-9a-f]+")) ||
            !fields[5].startsWith("/")
        ) return null
        return fields[5]
    }

    // A partial final record must not be mistaken for a complete path.
    internal fun completeLines(input: BoundedText): List<String> {
        val text = if (input.truncated && !input.text.endsWith('\n'))
            input.text.substringBeforeLast('\n', "") else input.text
        return text.lineSequence().filter { it.isNotBlank() }.toList()
    }

    internal data class BoundedText(val text: String, val bytes: Int, val truncated: Boolean)

    private fun readLimited(file: File): BoundedText =
        file.inputStream().use { readBounded(it, LIMIT) }

    internal fun readBounded(input: InputStream, max: Int): BoundedText {
        require(max > 0)
        val result = java.io.ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (result.size() < max) {
            val n = input.read(buf, 0, minOf(buf.size, max - result.size()))
            if (n < 0) break
            if (n == 0) {
                val byte = input.read()
                if (byte < 0) break
                result.write(byte)
            } else result.write(buf, 0, n)
        }
        val truncated = result.size() == max && input.read() != -1
        return BoundedText(result.toString("UTF-8"), result.size(), truncated)
    }

    internal fun fdCoverage(total: Int, attempted: Int, read: Int, vanished: Int): Boolean =
        total == attempted && read > 0 && read + vanished == attempted

    internal inline fun <T> withRecoverableFailure(onFailure: (Throwable) -> T, block: () -> T): T =
        try {
            block()
        } catch (cancellation: CancellationException) {
            throw cancellation
        } catch (failure: Exception) {
            onFailure(failure)
        } catch (failure: LinkageError) {
            onFailure(failure)
        }

    fun ownMaps(): Finding {
        return withRecoverableFailure(onFailure = { failure ->
            Finding("own_maps", Verdict.BLOCKED_AT_GATE, "${PlatformFailureName.of(failure)}: ${failure.message}")
        }) {
            val input = readLimited(File("/proc/self/maps"))
            val lines = completeLines(input)
            val hits = lines.filter { mapsPath(it)?.let(::isSpecificRuntimePath) == true }
            val truncated = input.truncated
            Finding("own_maps", if (hits.isNotEmpty()) Verdict.CONFIRMED else
                if (truncated) Verdict.INCONCLUSIVE else Verdict.NOT_OBSERVED,
                "pid=${Process.myPid()} mapsLines=${lines.size} hits=${hits.size} truncated=$truncated" +
                    hits.take(3).joinToString("") { " [${it.take(240)}]" })
        }
    }

    fun ownFdLinks(): Finding {
        val dir = File("/proc/self/fd")
        val files = dir.listFiles() ?: run {
            return Finding("own_fd", Verdict.BLOCKED_AT_GATE, "/proc/self/fd not listable")
        }
        var linksRead = 0
        var vanished = 0
        var failed = 0
        var fdInfoRead = 0
        val numeric = files.filter { it.name.toIntOrNull() != null }
        val attempted = numeric.take(512)
        val hits = mutableListOf<String>()
        for (f in attempted) {
            try {
                val target = Os.readlink(f.absolutePath)
                linksRead++
                if (isSpecificRuntimePath(target)) hits.add("fd=${f.name} -> ${target.take(240)}")
            } catch (error: ErrnoException) {
                if (error.errno == OsConstants.ENOENT || error.errno == OsConstants.EBADF) vanished++ else failed++
            } catch (cancellation: CancellationException) {
                throw cancellation
            } catch (_: Exception) { failed++ }
            try {
                File("/proc/self/fdinfo/${f.name}").inputStream().use { it.read() }
                fdInfoRead++
            } catch (cancellation: CancellationException) {
                throw cancellation
            } catch (_: Exception) { }
        }
        val complete = fdCoverage(numeric.size, attempted.size, linksRead, vanished)
        return Finding("own_fd",
            if (hits.isNotEmpty()) Verdict.CONFIRMED else if (linksRead == 0) Verdict.BLOCKED_AT_GATE
            else if (!complete) Verdict.INCONCLUSIVE else Verdict.NOT_OBSERVED,
            "fdEntries=${numeric.size} linksRead=$linksRead vanished=$vanished failed=$failed " +
                "fdinfoRead=$fdInfoRead complete=$complete hits=${hits.size}" +
                hits.take(3).joinToString("") { " [$it]" })
    }

    fun ownMounts(): Finding {
        return withRecoverableFailure(onFailure = { failure ->
            Finding("own_mounts", Verdict.BLOCKED_AT_GATE, "${PlatformFailureName.of(failure)}: ${failure.message}")
        }) {
            val input = readLimited(File("/proc/self/mounts"))
            val lines = completeLines(input)
            val hits = lines.filter { SuiRules.mountsPaths(it).any(SuiRules::isSpecificPath) }
            Finding("own_mounts", if (hits.isNotEmpty()) Verdict.CONFIRMED else if (input.truncated) Verdict.INCONCLUSIVE else Verdict.NOT_OBSERVED,
                "mountsLines=${lines.size} hits=${hits.size} truncated=${input.truncated}" +
                    hits.take(3).joinToString("") { " [${it.take(240)}]" })
        }
    }

    fun ownSelinuxContext(): Finding {
        return withRecoverableFailure(onFailure = { failure ->
            Finding("own_selinux_context", Verdict.BLOCKED_AT_GATE, "${PlatformFailureName.of(failure)}")
        }) {
            val context = readLimited(File("/proc/self/attr/current")).text
                .substringBefore('\u0000').trim().take(150)
            // The SELinux domain is a guard/identity check, not a Sui signal.
            Finding("own_selinux_context", Verdict.NON_SPECIFIC,
                "uid=${Process.myUid()} context=$context (environment only)")
        }
    }

    fun managerPackage(context: Context): Finding {
        return withRecoverableFailure(onFailure = { failure ->
            Finding("manager_package", Verdict.INCONCLUSIVE, "${PlatformFailureName.of(failure)}: ${failure.message}")
        }) {
            val pm = context.packageManager
            val manager = try {
                pm.getPackageInfo("rikka.sui", 0)
            } catch (_: PackageManager.NameNotFoundException) { null }
            val control = try {
                pm.getPackageInfo("com.eltavine.duckdetector.absent.package.control", 0)
            } catch (_: PackageManager.NameNotFoundException) { null }
            Finding("manager_package",
                if (manager == null) Verdict.NOT_OBSERVED else Verdict.NON_SPECIFIC,
                "rikka.sui visible=${manager != null}; missingControlVisible=${control != null}; " +
                    "manager presence does not prove Sui framework installed")
        }
    }

}
