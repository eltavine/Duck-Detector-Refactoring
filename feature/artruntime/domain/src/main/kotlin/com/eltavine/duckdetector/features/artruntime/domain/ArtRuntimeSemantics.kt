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

package com.eltavine.duckdetector.features.artruntime.domain

/**
 * Typed meanings for ART runtime signals. Raw identifiers and measurements remain fields so
 * presentation can describe the observation without parsing diagnostic text.
 */
sealed interface ArtRuntimeSignalSemantics {
    data class NativeMethod(val methodName: String, val modifiers: Int) : ArtRuntimeSignalSemantics
    data class TracerPid(val pid: Int) : ArtRuntimeSignalSemantics
    data class Jdwp(
        val connected: Boolean,
        val waiting: Boolean,
        val appDebuggable: Boolean,
    ) : ArtRuntimeSignalSemantics
    data object SeccompDisabled : ArtRuntimeSignalSemantics
    data class AgentThread(
        val comm: String,
        val count: Int,
        val tidSummary: String,
    ) : ArtRuntimeSignalSemantics
    data object GlibPair : ArtRuntimeSignalSemantics
}

/** Fixed summary wording selected by the repository's typed outcome branches. */
sealed interface ArtRuntimeMethodSummary {
    data class NativeFlagged(val count: Int) : ArtRuntimeMethodSummary
    data object Unavailable : ArtRuntimeMethodSummary
    data class CountPartial(val audited: Int, val expected: Int) : ArtRuntimeMethodSummary
    data class CleanWithCount(val count: Int) : ArtRuntimeMethodSummary
    data object Clean : ArtRuntimeMethodSummary
    data object Attached : ArtRuntimeMethodSummary
    data object Review : ArtRuntimeMethodSummary
    data object TracerPartial : ArtRuntimeMethodSummary
    data object AgentHit : ArtRuntimeMethodSummary
    data object GlibPair : ArtRuntimeMethodSummary
    data class ReadPartial(val read: Int, val unreadable: Int) : ArtRuntimeMethodSummary
}

enum class ArtRuntimeMethodDetail {
    MODIFIER_FLAGS,
    DEBUGGER_TRACER,
    TASK_THREADS,
}

enum class ArtRuntimeUnavailableReason {
    RUNTIME_FILES_UNOBSERVED,
}
