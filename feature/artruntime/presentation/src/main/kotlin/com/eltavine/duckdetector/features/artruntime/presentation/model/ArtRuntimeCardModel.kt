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

package com.eltavine.duckdetector.features.artruntime.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.HasHeadlineCopy
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.report.DetectorHeadline
import com.eltavine.duckdetector.features.artruntime.presentation.copy.ArtRuntimeCardCopy

data class ArtRuntimeCardModel(
    override val title: String,
    val subtitle: String,
    override val status: DetectorStatus,
    override val verdict: String,
    override val summary: String,
    val headerFacts: List<ArtRuntimeHeaderFactModel>,
    val metrics: List<ArtRuntimeMetricModel>,
    val signalRows: List<ArtRuntimeDetailRowModel>,
    val methodRows: List<ArtRuntimeDetailRowModel>,
    val scanRows: List<ArtRuntimeDetailRowModel>,
    val threadRows: List<ArtRuntimeThreadRowModel>,
    val inspectorVisible: Boolean,
    val totalTaskCount: Int,
    val artDaemonCount: Int,
    val copy: ArtRuntimeCardCopy,
) : DetectorHeadline, HasHeadlineCopy {
    override val typedCopy: DetectorHeadlineCopy get() = copy
}

enum class ArtRuntimeHeaderFact(val label: String) {
    METHODS("Methods"),
    DEBUGGER("Debugger"),
    TRACER("TracerPid"),
    THREADS("Threads"),
}

data class ArtRuntimeHeaderFactModel(
    val fact: ArtRuntimeHeaderFact,
    val value: String,
    val status: DetectorStatus,
) {
    val label: String get() = fact.label
}

enum class ArtRuntimeMetricKind(val label: String) {
    AUDITED_METHODS("Java methods"),
    SECCOMP_MODE("Seccomp"),
    ART_DAEMONS("ART daemons"),
}

data class ArtRuntimeMetricModel(
    val kind: ArtRuntimeMetricKind,
    val value: String,
    val status: DetectorStatus,
)

enum class ArtRuntimeRowIcon {
    METHOD_FLAG,
    DEBUGGER,
    THREADS,
}

data class ArtRuntimeDetailRowModel(
    val label: String,
    val value: String,
    val status: DetectorStatus,
    val detail: String? = null,
    val detailMonospace: Boolean = false,
    val icon: ArtRuntimeRowIcon? = null,
)

data class ArtRuntimeThreadRowModel(
    val groupLabel: String,
    val threadName: String,
    val summary: String,
)
