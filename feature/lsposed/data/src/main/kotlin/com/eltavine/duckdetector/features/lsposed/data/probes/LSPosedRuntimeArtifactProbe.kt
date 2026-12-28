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

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedText
import com.eltavine.duckdetector.features.lsposed.domain.copy.localized
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedPlural
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText
import java.io.File

data class LSPosedRuntimeArtifactProbeResult(
    val signals: List<LSPosedSignal>,
    val available: Boolean,
    val failureReason: String? = null,
    val failureCopy: LSPosedText? = null,
) {
    val hitCount: Int
        get() = signals.size

    val dangerHitCount: Int
        get() = signals.count { it.severity == LSPosedSignalSeverity.DANGER }

    val warningHitCount: Int
        get() = signals.count { it.severity == LSPosedSignalSeverity.WARNING }
}

class LSPosedRuntimeArtifactProbe(
    private val procUnixPath: String = PROC_UNIX_PATH,
    private val procFdPath: String = PROC_FD_PATH,
) {

    fun run(
        appPackageName: String,
    ): LSPosedRuntimeArtifactProbeResult {
        val unixContent = readTextFile(procUnixPath)
        val fdTargets = readFdTargets(procFdPath)
        val environment = runCatching { System.getenv().toMap() }.getOrNull()
        return evaluate(
            unixContent = unixContent,
            fdTargets = fdTargets,
            environment = environment,
            appPackageName = appPackageName,
        )
    }

    internal fun evaluate(
        unixContent: String?,
        fdTargets: List<String>?,
        environment: Map<String, String>?,
        appPackageName: String,
    ): LSPosedRuntimeArtifactProbeResult {
        val excludePatterns = buildExcludePatterns(appPackageName)
        val signals = mutableListOf<LSPosedSignal>()

        unixContent
            ?.lineSequence()
            ?.map { it.trim() }
            ?.filter { it.isNotBlank() }
            ?.filterNot { line -> shouldExclude(line, excludePatterns) }
            ?.filter(::containsFrameworkToken)
            ?.distinct()
            ?.toList()
            ?.takeIf { it.isNotEmpty() }
            ?.let { hits ->
                signals += LSPosedSignal(
                    id = "runtime_unix_sockets",
                    probe = LSPosedProbe.RUNTIME_ARTIFACT,
                    label = "Unix sockets",
                    value = "${hits.size} hit(s)",
                    group = LSPosedSignalGroup.RUNTIME,
                    severity = LSPosedSignalSeverity.DANGER,
                    detail = hits.joinToString(separator = "\n"),
                    detailMonospace = true,
                ).localized(
                    LSPosedCopyKey.SL_UNIX_SOCKETS,
                    value = lsposedPlural(LSPosedCopyKey.SV_HIT_COUNT, hits.size),
                )
            }

        fdTargets
            ?.map { it.trim() }
            ?.filter { it.isNotBlank() }
            ?.filterNot { target -> shouldExclude(target, excludePatterns) }
            ?.filter(::containsFrameworkToken)
            ?.distinct()
            ?.takeIf { it.isNotEmpty() }
            ?.let { hits ->
                signals += LSPosedSignal(
                    id = "runtime_file_descriptors",
                    probe = LSPosedProbe.RUNTIME_ARTIFACT,
                    label = "File descriptors",
                    value = "${hits.size} hit(s)",
                    group = LSPosedSignalGroup.RUNTIME,
                    severity = LSPosedSignalSeverity.DANGER,
                    detail = hits.joinToString(separator = "\n"),
                    detailMonospace = true,
                ).localized(
                    LSPosedCopyKey.SL_FILE_DESCRIPTORS,
                    value = lsposedPlural(LSPosedCopyKey.SV_HIT_COUNT, hits.size),
                )
            }

        environment
            ?.entries
            ?.mapNotNull { (key, value) ->
                buildEnvHit(key, value, excludePatterns)
            }
            ?.distinct()
            ?.takeIf { it.isNotEmpty() }
            ?.let { hits ->
                val kind = when {
                    hits.all { it.kind == EnvMatchKind.NAME } -> LSPosedRuntimeCopyKey.RT_ENV_NAME_DETAIL
                    hits.all { it.kind == EnvMatchKind.VALUE } -> LSPosedRuntimeCopyKey.RT_ENV_VALUE_DETAIL
                    else -> LSPosedRuntimeCopyKey.RT_ENV_MIXED_DETAIL
                }
                val rendered = if (kind == LSPosedRuntimeCopyKey.RT_ENV_MIXED_DETAIL) {
                    hits.joinToString("\n") { "${it.kind.tag}: ${it.rendered}" }
                } else {
                    hits.joinToString("\n") { it.rendered }
                }
                signals += LSPosedSignal(
                    id = "runtime_environment",
                    probe = LSPosedProbe.RUNTIME_ARTIFACT,
                    label = "Environment variables",
                    value = "${hits.size} hit(s)",
                    group = LSPosedSignalGroup.RUNTIME,
                    severity = LSPosedSignalSeverity.WARNING,
                    detail = hits.joinToString(separator = "\n") { it.rendered },
                    detailMonospace = true,
                ).localized(
                    LSPosedCopyKey.SL_ENVIRONMENT_VARIABLES,
                    value = lsposedPlural(LSPosedCopyKey.SV_HIT_COUNT, hits.size),
                    detail = lsposedText(kind, lsposedLiteral(rendered)),
                )
            }

        val available = unixContent != null || fdTargets != null || environment != null
        return LSPosedRuntimeArtifactProbeResult(
            signals = signals,
            available = available,
            failureReason = if (available) null else "Runtime artifact inputs were not readable from the current app context.",
            failureCopy = if (available) null else lsposedText(
                LSPosedRuntimeCopyKey.RT_RUNTIME_ARTIFACTS_FAILURE,
            ),
        )
    }

    private fun buildEnvHit(
        key: String,
        value: String,
        excludePatterns: List<String>,
    ): EnvHit? {
        val rendered = "$key=$value"
        if (shouldExclude(rendered, excludePatterns)) {
            return null
        }

        val lowerKey = key.lowercase()
        val lowerValue = value.lowercase()
        return when {
            containsFrameworkToken(lowerKey) -> EnvHit(
                "Name: $rendered".trimToPreview(),
                EnvMatchKind.NAME,
            )
            containsFrameworkToken(lowerValue) -> EnvHit(
                "Value: $rendered".trimToPreview(),
                EnvMatchKind.VALUE,
            )
            else -> null
        }
    }

    private data class EnvHit(val rendered: String, val kind: EnvMatchKind)

    private enum class EnvMatchKind(val tag: String) {
        NAME("name"),
        VALUE("value"),
    }

    private fun buildExcludePatterns(
        appPackageName: String,
    ): List<String> {
        return buildList {
            addAll(LSPosedProbeSupport.runtimeExcludePatterns)
            add(appPackageName.lowercase())
        }
    }

    private fun shouldExclude(
        text: String,
        excludePatterns: List<String>,
    ): Boolean {
        val lower = text.lowercase()
        return excludePatterns.any { token -> lower.contains(token) }
    }

    private fun readTextFile(
        path: String,
    ): String? {
        val file = File(path)
        if (!file.exists() || !file.canRead()) {
            return null
        }
        return runCatching { file.readText() }.getOrNull()
    }

    private fun readFdTargets(
        directoryPath: String,
    ): List<String>? {
        val directory = File(directoryPath)
        if (!directory.exists() || !directory.isDirectory) {
            return null
        }

        return runCatching {
            directory.listFiles()
                ?.mapNotNull { file ->
                    runCatching { file.canonicalPath }.getOrNull()
                }
                .orEmpty()
        }.getOrNull()
    }

    private companion object {
        private const val PROC_UNIX_PATH = "/proc/self/net/unix"
        private const val PROC_FD_PATH = "/proc/self/fd"
    }
}
