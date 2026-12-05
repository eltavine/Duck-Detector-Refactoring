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

import android.app.Activity
import android.app.Application
import android.app.Instrumentation
import android.content.Context
import android.content.ContextWrapper
import android.os.Bundle
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignal
import java.lang.reflect.Modifier

data class ArtMethodFlagProbeResult(
    val auditedCount: Int,
    val nativeFlaggedCount: Int,
    val signals: List<ArtRuntimeSignal>,
)

internal data class AuditedMethodSample(
    val id: String,
    val displayName: String,
    val modifiers: Int,
)

class ArtFrameworkMethodFlagProbe {

    fun run(): ArtMethodFlagProbeResult {
        val samples = TARGETS.mapNotNull { target ->
            runCatching {
                val method = target.owner.getDeclaredMethod(target.methodName, *target.paramTypes)
                AuditedMethodSample(
                    id = target.id,
                    displayName = target.displayName,
                    modifiers = method.modifiers,
                )
            }.getOrNull()
        }
        return evaluate(samples)
    }

    internal fun evaluate(samples: List<AuditedMethodSample>): ArtMethodFlagProbeResult {
        val signals = mutableListOf<ArtRuntimeSignal>()
        var nativeCount = 0

        samples.forEach { sample ->
            if (Modifier.isNative(sample.modifiers)) {
                nativeCount++
                signals += ArtRuntimeSignal(
                    id = "method_native_${sample.id}",
                    probe = ArtRuntimeProbeKind.METHOD_MODIFIERS,
                    label = sample.displayName,
                    value = "Modifier.NATIVE",
                    severity = ArtRuntimeSeverity.DANGER,
                    detail = "${sample.displayName} carries kAccNative (modifiers=0x${sample.modifiers.toString(16)}); AOSP implements this lifecycle method in Java bytecode.",
                    detailMonospace = true,
                )
            }
        }

        return ArtMethodFlagProbeResult(
            auditedCount = samples.size,
            nativeFlaggedCount = nativeCount,
            signals = signals,
        )
    }

    private class MethodTarget(
        val id: String,
        val displayName: String,
        val owner: Class<*>,
        val methodName: String,
        val paramTypes: Array<Class<*>>,
    )

    private companion object {
        private val TARGETS = listOf(
            MethodTarget(
                id = "application_oncreate",
                displayName = "Application.onCreate",
                owner = Application::class.java,
                methodName = "onCreate",
                paramTypes = emptyArray(),
            ),
            MethodTarget(
                id = "instrumentation_call_app_oncreate",
                displayName = "Instrumentation.callApplicationOnCreate",
                owner = Instrumentation::class.java,
                methodName = "callApplicationOnCreate",
                paramTypes = arrayOf(Application::class.java),
            ),
            MethodTarget(
                id = "context_wrapper_attach",
                displayName = "ContextWrapper.attachBaseContext",
                owner = ContextWrapper::class.java,
                methodName = "attachBaseContext",
                paramTypes = arrayOf(Context::class.java),
            ),
            MethodTarget(
                id = "activity_oncreate",
                displayName = "Activity.onCreate",
                owner = Activity::class.java,
                methodName = "onCreate",
                paramTypes = arrayOf(Bundle::class.java),
            ),
            MethodTarget(
                id = "classloader_loadclass",
                displayName = "ClassLoader.loadClass",
                owner = ClassLoader::class.java,
                methodName = "loadClass",
                paramTypes = arrayOf(String::class.java),
            ),
        )
    }
}
