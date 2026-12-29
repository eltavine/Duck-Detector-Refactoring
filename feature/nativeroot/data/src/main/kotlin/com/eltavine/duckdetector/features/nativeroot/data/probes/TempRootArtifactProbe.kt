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
import com.eltavine.duckdetector.core.platform.PathState
import com.eltavine.duckdetector.core.platform.PathStat
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFinding
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingKind
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingSeverity
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootGroup
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText
import java.io.File
import java.io.IOException
import java.util.concurrent.TimeUnit

data class TempRootArtifactProbeResult(
    val available: Boolean,
    val checkedCount: Int,
    val findings: List<NativeRootFinding>,
    val tempRootDetected: Boolean,
    val cveExploitDetected: Boolean,
    val detail: String,
) {
    val hitCount: Int
        get() = findings.size
}

/**
 * Scans /data/local/tmp for file artifacts associated with temporary root exploits
 * (ksud, temp_su, ksu-helper, ksu-payload, libcve43499root.so).
 * When any filename contains "cve43499" or "cve-2026-43499" (case-insensitive),
 * the probe flags an active CVE-2026-43499 temp root exploit.
 *
 * Because /data/local/tmp is typically owned by shell:shell with mode drwxrwx--x,
 * apps cannot enumerate the directory (listFiles returns null). The probe uses a
 * three-phase strategy:
 * 1. Try File.listFiles() (works on permissive SELinux or if app has shell GID).
 * 2. Try "ls /data/local/tmp" via ProcessBuilder (works if the app can exec ls with
 *    inherited permissions).
 * 3. Fall back to stat on known artifact filenames. AOSP grants untrusted apps getattr on
 *    shell_data_file (system/sepolicy untrusted_app_all.te) and the directory lets others
 *    traverse it, but a policy that denies the stat must not read as an absent file.
 *
 * The CVE-2026-43499 names are those public temp-root tools stage here. A staged file shows the
 * tooling was placed on the device, not that an escalation succeeded or is still active.
 */
class TempRootArtifactProbe internal constructor(
    private val pathState: (String) -> PathState,
) {

    constructor() : this(PathStat::of)

    fun run(): TempRootArtifactProbeResult {
        val tmpDir = File(TMP_PATH)

        // Phase 1: Direct listing via Java File API
        val entries = try {
            tmpDir.listFiles()?.toList()
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }

        if (entries != null) {
            return evaluate(entries.map { it.name })
        }

        // Phase 2: Try listing via ProcessBuilder("ls", path)
        val lsEntries = execListing(TMP_PATH)
        if (lsEntries.isNotEmpty()) {
            return evaluate(lsEntries)
        }

        // Phase 3: Probe known filenames individually using File.exists()
        // The directory has --x for others, so stat on known paths works.
        return probeKnownFiles()
    }

    internal fun evaluate(fileNames: List<String>): TempRootArtifactProbeResult {
        val findings = mutableListOf<NativeRootFinding>()
        var cveExploitDetected = false

        fileNames.forEach { name ->
            val lowerName = name.lowercase()
            val isCveExploit = lowerName.contains(CVE_ID_SHORT) ||
                    lowerName.contains(CVE_ID_FULL)
            val isKnownArtifact = KNOWN_ARTIFACT_PREFIXES.any { prefix ->
                lowerName.startsWith(prefix)
            } || KNOWN_ARTIFACT_EXACT.any { exact ->
                lowerName == exact
            }

            if (isCveExploit) {
                cveExploitDetected = true
                findings += NativeRootFinding(
                    id = "temp_root_cve_${findings.size}",
                    label = "Temp root CVE exploit artifact",
                    kind = NativeRootFindingKind.TEMP_ROOT_CVE_ARTIFACT,
                    value = name,
                    detail = "File \"$name\" in $TMP_PATH matches the CVE-2026-43499 temp root tooling, so that tooling was staged on this device.",
                    group = NativeRootGroup.PATH,
                    severity = NativeRootFindingSeverity.DANGER,
                    detailMonospace = true,
                    copy = NativeRootFindingCopy(
                        label = DomainCopyText.Message(NativeRootCopyId.FINDING_TEMP_ROOT_CVE_ARTIFACT),
                        detail = DomainCopyText.Message(
                            NativeRootCopyId.TEMP_ROOT_DETAIL_CVE,
                            DomainCopyArg.Literal(name),
                            DomainCopyArg.Literal(TMP_PATH),
                        ),
                    ),
                )
            } else if (isKnownArtifact) {
                findings += NativeRootFinding(
                    id = "temp_root_artifact_${findings.size}",
                    label = "Temp root artifact",
                    kind = NativeRootFindingKind.TEMP_ROOT_ARTIFACT,
                    value = name,
                    detail = "File \"$name\" in $TMP_PATH is a known temporary root infrastructure artifact (ksud/temp_su/ksu-helper/ksu-payload).",
                    group = NativeRootGroup.PATH,
                    severity = NativeRootFindingSeverity.DANGER,
                    detailMonospace = true,
                    copy = NativeRootFindingCopy(
                        label = DomainCopyText.Message(NativeRootCopyId.FINDING_TEMP_ROOT_ARTIFACT),
                        detail = DomainCopyText.Message(
                            NativeRootCopyId.TEMP_ROOT_DETAIL_ARTIFACT,
                            DomainCopyArg.Literal(name),
                            DomainCopyArg.Literal(TMP_PATH),
                        ),
                    ),
                )
            }
        }

        val tempRootDetected = findings.isNotEmpty()

        return TempRootArtifactProbeResult(
            available = true,
            checkedCount = fileNames.size,
            findings = findings,
            tempRootDetected = tempRootDetected,
            cveExploitDetected = cveExploitDetected,
            detail = if (tempRootDetected) {
                "${findings.size} temp root artifact(s) found in $TMP_PATH."
            } else {
                "No temp root artifacts in $TMP_PATH (${fileNames.size} entries scanned)."
            },
        )
    }

    /** Stats known artifact filenames when the directory itself cannot be listed. */
    internal fun probeKnownFiles(): TempRootArtifactProbeResult {
        val states = KNOWN_PROBE_FILENAMES.associateWith { filename -> pathState("$TMP_PATH/$filename") }
        val foundNames = states.filterValues { it == PathState.PRESENT }.keys.toList()
        val unobservable = states.count { it.value == PathState.NOT_OBSERVABLE }

        if (foundNames.isEmpty() && unobservable > 0) {
            return TempRootArtifactProbeResult(
                available = false,
                checkedCount = KNOWN_PROBE_FILENAMES.size - unobservable,
                findings = emptyList(),
                tempRootDetected = false,
                cveExploitDetected = false,
                detail = "$unobservable of ${KNOWN_PROBE_FILENAMES.size} known paths in $TMP_PATH could not be checked, so their absence is not established.",
            )
        }

        if (foundNames.isEmpty()) {
            return TempRootArtifactProbeResult(
                available = true,
                checkedCount = KNOWN_PROBE_FILENAMES.size,
                findings = emptyList(),
                tempRootDetected = false,
                cveExploitDetected = false,
                detail = "Probed ${KNOWN_PROBE_FILENAMES.size} known paths in $TMP_PATH; none found.",
            )
        }

        return evaluate(foundNames)
    }

    /**
     * Attempts to list the directory via ProcessBuilder("ls", path).
     * Returns the list of filenames or empty if listing fails.
     */
    private fun execListing(path: String): List<String> {
        var process: Process? = null
        return try {
            process = ProcessBuilder("ls", path)
                .redirectErrorStream(true)
                .start()
            val lines = process.inputStream.bufferedReader().useLines { seq ->
                seq.filter { it.isNotBlank() && it != "." && it != ".." }
                    .map { it.trim() }
                    .toList()
            }
            if (!process.waitFor(LS_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                return emptyList()
            }
            if (process.exitValue() != 0) emptyList() else lines
        } catch (_: Exception) {
            emptyList()
        } finally {
            process?.destroy()
        }
    }

    private companion object {
        private const val TMP_PATH = "/data/local/tmp"
        private const val CVE_ID_SHORT = "cve43499"
        private const val CVE_ID_FULL = "cve-2026-43499"
        private const val LS_TIMEOUT_SECONDS = 3L

        // Prefix-matched: catches ksud-aarch64-linux-android, ksud-s25u-kdp, temp_su.sock, etc.
        private val KNOWN_ARTIFACT_PREFIXES = listOf(
            "ksud",
            "temp_su",
        )

        // Exact-matched (lowercase)
        private val KNOWN_ARTIFACT_EXACT = listOf(
            "ksu-helper",
            "ksu-payload",
        )

        /**
         * Known filenames to probe individually via File.exists() when directory listing
         * is denied. This covers common ksud build variants, temp_su socket, ksu-helper,
         * ksu-payload, and the CVE exploit library.
         */
        private val KNOWN_PROBE_FILENAMES = listOf(
            // ksud binary variants (arch + device-specific)
            "ksud",
            "ksud-aarch64-linux-android",
            "ksud-arm-linux-androideabi",
            "ksud-x86_64-linux-android",
            "ksud-i686-linux-android",
            "ksud-s25u-kdp",
            "ksud-s25-kdp",
            "ksud-s24u-kdp",
            "ksud-s24-kdp",
            "ksud-pixel9-kdp",
            "ksud-pixel8-kdp",
            "ksud-nothing2-kdp",
            // temp_su socket/binary
            "temp_su",
            "temp_su.sock",
            "temp_su.socket",
            // ksu utilities
            "ksu-helper",
            "ksu-payload",
            // CVE-2026-43499 exploit artifacts
            "libcve43499root.so",
            "cve43499",
            "cve-2026-43499",
            "cve43499.sh",
            "cve-2026-43499.sh",
        )
    }
}
