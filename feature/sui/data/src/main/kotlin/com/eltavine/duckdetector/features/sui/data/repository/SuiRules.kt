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

/** Only observations available to the tested app UID can produce a positive. */
enum class Verdict { CONFIRMED, NOT_OBSERVED, BLOCKED_AT_GATE, INCONCLUSIVE, NON_SPECIFIC }

data class Finding(val id: String, val verdict: Verdict, val evidence: String) {
    override fun toString(): String = "[$verdict] $id: $evidence"
}

data class PathRule(val id: String, val path: String, val control: String,
                    val highSpecificity: Boolean = true)

data class PathSample(
    val statErr: Int, val lstatErr: Int, val openErr: Int,
    val mode: Int, val uid: Int, val size: Long, val first4: String,
) {
    val present: Boolean get() = statErr == 0 || lstatErr == 0
    val absent: Boolean get() = statErr == 2 || statErr == 20 // ENOENT / ENOTDIR
    val denied: Boolean get() = statErr == 13 || statErr == 1 // EACCES / EPERM
    companion object {
        fun parse(raw: String): PathSample {
            val parts = raw.split('|')
            require(parts.size == 7) { "native response field count=${parts.size}" }
            return PathSample(parts[0].toInt(), parts[1].toInt(), parts[2].toInt(),
                parts[3].toInt(8), parts[4].toInt(), parts[5].toLong(), parts[6])
        }
    }
}

object SuiRules {
    // Static known paths: no privileged listing, no guessing, no path passed from root.
    val fixedPaths: List<PathRule> = listOf(
        PathRule("legacy_apk", "/data/system/sui/sui.apk", "/data/system/sui/__sui_probe_control__"),
        PathRule("legacy_dex", "/data/system/sui/sui.dex", "/data/system/sui/__sui_probe_control__"),
        PathRule("legacy_work_dir", "/data/system/sui", "/data/system/__sui_probe_control__"),
        PathRule("adb_wrapper", "/apex/com.android.adbd/bin/adbd_real", "/apex/com.android.adbd/bin/__sui_probe_control__", false),
        PathRule("adb_sui_preload64", "/apex/com.android.adbd/lib64/libsui_adbd_preload.so", "/apex/com.android.adbd/lib64/__sui_probe_control__"),
        PathRule("adb_sui_preload32", "/apex/com.android.adbd/lib/libsui_adbd_preload.so", "/apex/com.android.adbd/lib/__sui_probe_control__"),
    )

    fun classifyPath(rule: PathRule, sample: PathSample, control: PathSample): Finding {
        val proof = "stat=${sample.statErr} lstat=${sample.lstatErr} open=${sample.openErr}" +
            " mode=${sample.mode.toString(8)} uid=${sample.uid} size=${sample.size}" +
            " first4=${sample.first4} control.stat=${control.statErr}"
        val verdict = when {
            sample.present && rule.highSpecificity -> Verdict.CONFIRMED
            sample.present -> Verdict.NON_SPECIFIC // Generic wrapper alone is not Sui evidence.
            sample.absent -> Verdict.NOT_OBSERVED
            sample.denied -> Verdict.BLOCKED_AT_GATE
            else -> Verdict.INCONCLUSIVE
        }
        return Finding(rule.id, verdict, "${rule.path} $proof")
    }

    fun classifyBinder(transacted: Boolean?, binderReturned: Boolean?, error: String?): Finding {
        val verdict = when {
            binderReturned == true -> Verdict.CONFIRMED
            transacted == false -> Verdict.NOT_OBSERVED
            error != null -> Verdict.BLOCKED_AT_GATE
            else -> Verdict.INCONCLUSIVE
        }
        return Finding("hidden_binder", verdict,
            "_SUI transact=$transacted returnedBinder=$binderReturned error=${error ?: "none"}")
    }

    // Filesystem paths are case-sensitive. Only exact deployment roots and
    // known files qualify, not names mentioned in arbitrary record fields.
    private val moduleRoots = listOf("/data/adb/modules/zygisk-sui", "/adb/modules/zygisk-sui", "/data/system/sui")
    private val knownFiles = fixedPaths.filter {
        it.highSpecificity && it.path.startsWith("/apex/")
    }.map { it.path }.toSet()

    internal fun isSpecificPath(path: String): Boolean {
        if (!path.startsWith("/") || path.split('/').any { it == "." || it == ".." }) return false
        return path in knownFiles || moduleRoots.any { path == it || path.startsWith("$it/") }
    }

    // Linux mountinfo/mounts encode whitespace and backslashes as octal escapes.
    private val mountEscape = Regex("""\\(040|011|012|134)""")
    private fun decodeMountPath(value: String): String = mountEscape.replace(value) {
        it.groupValues[1].toInt(8).toChar().toString()
    }

    internal fun mountInfoPaths(line: String): List<String> {
        val halves = line.split(" - ", limit = 2)
        if (halves.size != 2) return emptyList()
        val left = halves[0].split(' ')
        val right = halves[1].split(' ')
        if (left.size < 6 || right.size < 3 ||
            left[0].toLongOrNull() == null || left[1].toLongOrNull() == null ||
            !left[3].startsWith("/") || !left[4].startsWith("/")
        ) return emptyList()
        return listOf(left[3], left[4], right[1]).map(::decodeMountPath)
    }

    internal fun mountsPaths(line: String): List<String> {
        val fields = line.trimEnd().split(' ')
        if (fields.size != 6 || !fields[1].startsWith("/") ||
            fields[4].toIntOrNull() == null || fields[5].toIntOrNull() == null
        ) return emptyList()
        return listOf(fields[0], fields[1]).map(::decodeMountPath)
    }

    fun isSpecificMount(line: String): Boolean = mountInfoPaths(line).any(::isSpecificPath)
}
