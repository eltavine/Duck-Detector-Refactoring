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

package com.eltavine.duckdetector.features.artruntime.data.probes

import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignal
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignalSemantics
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeThreadCategory
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeThreadEntry
import java.io.File

data class ArtRuntimeThreadAuditResult(
    val taskListReadable: Boolean,
    val totalTaskCount: Int,
    val unreadableTaskCount: Int = 0,
    val artDaemonThreadCount: Int,
    val signals: List<ArtRuntimeSignal>,
    val entries: List<ArtRuntimeThreadEntry>,
)

class ArtRuntimeThreadAuditProbe(
    private val taskDir: File = File("/proc/self/task"),
) {

    fun run(): ArtRuntimeThreadAuditResult {
        val taskFolders = runCatching { taskDir.listFiles() }.getOrNull()
            ?: return ArtRuntimeThreadAuditResult(
                taskListReadable = false,
                totalTaskCount = 0,
                unreadableTaskCount = 0,
                artDaemonThreadCount = 0,
                signals = emptyList(),
                entries = emptyList(),
            )

        var unreadableCount = 0
        val comms = buildList {
            for (tidDir in taskFolders) {
                val comm = runCatching { File(tidDir, "comm").readText().trim() }.getOrNull()
                if (comm.isNullOrEmpty()) {
                    unreadableCount++
                } else {
                    add(Pair(tidDir.name, comm))
                }
            }
        }
        return evaluate(comms, unreadableTaskCount = unreadableCount)
    }

    internal fun evaluate(
        taskComms: List<Pair<String, String>>,
        unreadableTaskCount: Int = 0,
    ): ArtRuntimeThreadAuditResult {
        val signals = mutableListOf<ArtRuntimeSignal>()
        val groupedNames = taskComms.groupBy({ it.second }, { it.first })

        var artDaemonCount = 0
        var hasGmain = false
        var hasGdbus = false
        var hasExplicitAgent = false
        val entries = mutableListOf<ArtRuntimeThreadEntry>()

        groupedNames.entries
            .sortedBy { it.key }
            .forEach { (comm, tids) ->
                val lowered = comm.lowercase()
                val tidSummary = "count=${tids.size} · tid=${tids.take(3).joinToString(",")}"
                when {
                    DANGER_AGENT_COMMS.any { lowered.contains(it) } -> {
                        hasExplicitAgent = true
                        signals += ArtRuntimeSignal(
                            id = "task_agent_${sanitizeId(lowered)}",
                            probe = ArtRuntimeProbeKind.TASK_THREADS,
                            label = "Agent thread ($comm)",
                            value = "${tids.size} thread(s)",
                            severity = ArtRuntimeSeverity.DANGER,
                            detail = "/proc/self/task exposed instrumentation worker '$comm' ($tidSummary).",
                            detailMonospace = true,
                            semantics = ArtRuntimeSignalSemantics.AgentThread(
                                comm = comm,
                                count = tids.size,
                                tidSummary = tidSummary,
                            ),
                        )
                        entries += ArtRuntimeThreadEntry(
                            category = ArtRuntimeThreadCategory.INSTRUMENTATION_SUSPECT,
                            name = comm,
                            summary = tidSummary,
                        )
                    }

                    lowered == "gmain" || lowered == "gdbus" -> {
                        if (lowered == "gmain") hasGmain = true
                        if (lowered == "gdbus") hasGdbus = true
                        entries += ArtRuntimeThreadEntry(
                            category = ArtRuntimeThreadCategory.INSTRUMENTATION_SUSPECT,
                            name = comm,
                            summary = tidSummary,
                        )
                    }

                    isArtDaemonName(lowered) -> {
                        artDaemonCount += tids.size
                        if (entries.count { it.category == ArtRuntimeThreadCategory.ART_DAEMON } < MAX_CATEGORY_ENTRIES) {
                            entries += ArtRuntimeThreadEntry(
                                category = ArtRuntimeThreadCategory.ART_DAEMON,
                                name = comm,
                                summary = tidSummary,
                            )
                        }
                    }

                    else -> {
                        if (entries.count { it.category == ArtRuntimeThreadCategory.APP_AND_NATIVE } < MAX_CATEGORY_ENTRIES) {
                            entries += ArtRuntimeThreadEntry(
                                category = ArtRuntimeThreadCategory.APP_AND_NATIVE,
                                name = comm,
                                summary = tidSummary,
                            )
                        }
                    }
                }
            }

        if (!hasExplicitAgent && hasGmain && hasGdbus) {
            signals += ArtRuntimeSignal(
                id = "task_glib_pair",
                probe = ArtRuntimeProbeKind.TASK_THREADS,
                label = "GLib event loop pair",
                value = "gmain + gdbus",
                severity = ArtRuntimeSeverity.WARNING,
                detail = "Both 'gmain' and 'gdbus' threads exist in /proc/self/task; native GLib loops are used by Frida Gum as well as legitimate GLib consumers.",
                detailMonospace = true,
                semantics = ArtRuntimeSignalSemantics.GlibPair,
            )
        }

        return ArtRuntimeThreadAuditResult(
            taskListReadable = true,
            totalTaskCount = taskComms.size,
            unreadableTaskCount = unreadableTaskCount,
            artDaemonThreadCount = artDaemonCount,
            signals = signals,
            entries = entries,
        )
    }

    private fun isArtDaemonName(lowered: String): Boolean {
        return ART_DAEMON_PREFIXES.any { lowered.startsWith(it) }
    }

    private fun sanitizeId(raw: String): String =
        raw.replace(NON_ID_CHARS, "_").trim('_')

    private companion object {
        private val NON_ID_CHARS = Regex("[^a-z0-9]+")
        private const val MAX_CATEGORY_ENTRIES = 12

        private val DANGER_AGENT_COMMS = listOf(
            "gum-js-loop",
            "pool-frida",
            "frida-gadget",
            "linjector",
        )

        private val ART_DAEMON_PREFIXES = listOf(
            "jit thread pool",
            "heaptaskdaemon",
            "referencequeued",
            "finalizerdaemon",
            "finalizerwatchd",
            "profile saver",
            "adb-jdwp",
            "jdwp",
            "signal catcher",
        )
    }
}
