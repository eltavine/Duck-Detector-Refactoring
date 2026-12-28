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

import android.content.res.Resources
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity

data class LSPosedClassProbeResult(
    val signals: List<LSPosedSignal>,
    val hitCount: Int,
)

class LSPosedClassProbe {

    fun run(): LSPosedClassProbeResult = evaluate(
        candidateLoaders = linkedSetOf(
            javaClass.classLoader,
            Thread.currentThread().contextClassLoader,
            null,
        ),
        findClass = { className, loader ->
            Class.forName(className, false, loader)
        },
        resourceClassNames = systemResourceClassNames(),
    )

    internal fun evaluate(
        candidateLoaders: Set<ClassLoader?>,
        findClass: (String, ClassLoader?) -> Class<*>,
        resourceClassNames: List<String> = emptyList(),
    ): LSPosedClassProbeResult {
        val signals = mutableListOf<LSPosedSignal>()
        var hitCount = 0
        val hiddenErrors = linkedSetOf<String>()

        CLASS_FAMILIES.forEach { family ->
            val hits = mutableListOf<String>()
            family.classNames.forEach { className ->
                var loaded = false
                candidateLoaders.forEach { loader ->
                    if (loaded) {
                        return@forEach
                    }
                    try {
                        findClass(className, loader)
                        hits += className
                        loaded = true
                    } catch (_: ClassNotFoundException) {
                        Unit
                    } catch (throwable: Throwable) {
                        throwable.message
                            ?.takeIf { containsFrameworkToken(it) }
                            ?.let { hiddenErrors += "$className -> $it" }
                    }
                }
            }

            if (hits.isNotEmpty()) {
                hitCount += hits.size
                signals += LSPosedSignal(
                    id = "class_${family.id}",
                    probe = LSPosedProbe.CLASS,
                    label = family.label,
                    value = "Loaded",
                    group = LSPosedSignalGroup.RUNTIME,
                    severity = LSPosedSignalSeverity.DANGER,
                    detail = hits.joinToString(separator = "\n"),
                    detailMonospace = true,
                )
            }
        }

        val resourceHits = RESOURCE_HOOK_CLASS_NAMES.filter { it in resourceClassNames }
        if (resourceHits.isNotEmpty()) {
            hitCount += resourceHits.size
            signals += LSPosedSignal(
                id = "class_xposed_resources",
                probe = LSPosedProbe.CLASS,
                label = "Xposed resource classes",
                value = "Loaded",
                group = LSPosedSignalGroup.RUNTIME,
                severity = LSPosedSignalSeverity.DANGER,
                detail = resourceHits.joinToString(separator = "\n"),
                detailMonospace = true,
            )
        }

        if (hiddenErrors.isNotEmpty()) {
            signals += LSPosedSignal(
                id = "class_hidden_errors",
                probe = LSPosedProbe.CLASS,
                label = "Class loading anomalies",
                value = "Review",
                group = LSPosedSignalGroup.RUNTIME,
                severity = LSPosedSignalSeverity.WARNING,
                detail = hiddenErrors.joinToString(separator = "\n"),
                detailMonospace = true,
            )
        }

        return LSPosedClassProbeResult(
            signals = signals,
            hitCount = hitCount,
        )
    }

    private fun containsFrameworkToken(message: String): Boolean {
        val lower = message.lowercase()
        return FRAMEWORK_TOKENS.any { token -> lower.contains(token) }
    }

    private fun systemResourceClassNames(): List<String> {
        // The resource hook class lives in an in-memory loader outside the app loader
        // parent chain, but remains visible through the live Resources object hierarchy.
        val names = mutableListOf<String>()
        var current: Class<*>? = Resources.getSystem().javaClass
        while (current != null) {
            names += current.name
            current = current.superclass
        }
        return names
    }

    private data class ClassFamily(
        val id: String,
        val label: String,
        val classNames: List<String>,
    )

    private companion object {
        private val FRAMEWORK_TOKENS = listOf(
            "lsposed",
            "xposed",
            "lspd",
            "lspatch",
            "libxposed",
        )

        private val RESOURCE_HOOK_CLASS_NAMES = listOf(
            "xposed.dummy.XResourcesSuperClass",
        )

        private val CLASS_FAMILIES = listOf(
            ClassFamily(
                id = "legacy_api",
                label = "Legacy Xposed API",
                classNames = listOf(
                    "de.robv.android.xposed.XposedBridge",
                    "de.robv.android.xposed.XposedHelpers",
                    "de.robv.android.xposed.XC_MethodHook",
                    "de.robv.android.xposed.XC_MethodReplacement",
                    "de.robv.android.xposed.XSharedPreferences",
                    "de.robv.android.xposed.callbacks.XC_LoadPackage",
                ),
            ),
            ClassFamily(
                id = "libxposed_api",
                label = "libXposed API",
                classNames = listOf(
                    "io.github.libxposed.api.XposedInterface",
                    "io.github.libxposed.api.XposedModule",
                    "io.github.libxposed.api.XposedModuleInterface",
                ),
            ),
            ClassFamily(
                id = "lsposed_runtime",
                label = "LSPosed service classes",
                classNames = listOf(
                    "org.lsposed.lspd.core.Main",
                    "org.lsposed.lspd.service.LSPosedService",
                ),
            ),
        )
    }
}
