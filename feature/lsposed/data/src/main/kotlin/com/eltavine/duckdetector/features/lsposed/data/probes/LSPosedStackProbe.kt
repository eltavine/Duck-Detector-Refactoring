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
import com.eltavine.duckdetector.features.lsposed.domain.copy.localized
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText

data class LSPosedStackProbeResult(
    val signals: List<LSPosedSignal>,
    val hitCount: Int,
)

class LSPosedStackProbe {

    fun run(): LSPosedStackProbeResult {
        val signals = buildList {
            addAll(
                analyzeStack(
                    id = "current",
                    label = "Current thread stack",
                    labelKey = LSPosedCopyKey.SL_CURRENT_STACK,
                    frames = Thread.currentThread().stackTrace,
                ),
            )
            addAll(
                analyzeStack(
                    id = "throwable",
                    label = "Synthetic throwable stack",
                    labelKey = LSPosedCopyKey.SL_SYNTHETIC_STACK,
                    frames = Throwable().stackTrace,
                ),
            )
        }
        return LSPosedStackProbeResult(
            signals = signals,
            hitCount = signals.size,
        )
    }

    private fun analyzeStack(
        id: String,
        label: String,
        labelKey: LSPosedCopyKey,
        frames: Array<StackTraceElement>,
    ): List<LSPosedSignal> {
        val filteredFrames = frames.filterNot { frame ->
            frame.className.startsWith("java.lang.Thread") ||
                    frame.className.startsWith("java.lang.Throwable") ||
                    frame.className.startsWith(javaClass.name)
        }
        val rendered = filteredFrames.joinToString(separator = "\n") { it.toString() }
        val token = STACK_SIGNATURES.firstOrNull { signature ->
            rendered.contains(signature, ignoreCase = true)
        } ?: return emptyList()

        val framesPreview = filteredFrames.take(8).joinToString("\n") { it.toString() }
        return listOf(
            LSPosedSignal(
                id = "stack_$id",
                probe = LSPosedProbe.STACK,
                label = label,
                value = "Matched",
                group = LSPosedSignalGroup.RUNTIME,
                severity = LSPosedSignalSeverity.DANGER,
                detail = buildString {
                    appendLine("Matched: $token")
                    filteredFrames.take(8).forEach { frame ->
                        appendLine(frame.toString())
                    }
                }.trim(),
                detailMonospace = true,
            ).localized(
                labelKey,
                value = lsposedText(LSPosedCopyKey.SV_MATCHED),
                detail = lsposedText(
                    LSPosedCopyKey.SD_STACK,
                    lsposedLiteral(token),
                    lsposedLiteral(framesPreview),
                ),
            ),
        )
    }

    private companion object {
        private val STACK_SIGNATURES = listOf(
            "de.robv.android.xposed.XposedBridge.main",
            "de.robv.android.xposed.XposedBridge.handleHookedMethod",
            "de.robv.android.xposed.XposedBridge.invokeOriginalMethodNative",
            "LSPosedBridge",
            "EdXposedBridge",
            "XC_MethodHook",
            "LSPHooker_",
            "callBeforeHookedMethod",
            "callAfterHookedMethod",
            "invokeOriginalMethod",
            "(LSP)",
        )
    }
}
