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

package com.eltavine.duckdetector.features.selinux.data.repository

import com.eltavine.duckdetector.core.platform.PathState
import com.eltavine.duckdetector.core.platform.PathStat
import com.eltavine.duckdetector.features.selinux.data.probes.SelinuxAuditRuntimeProbe
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditEvidence
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityAnalysis
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityState
import java.io.File

internal fun analyzeAuditIntegrity(
    auditRuntimeProbe: SelinuxAuditRuntimeProbe,
): SelinuxAuditIntegrityAnalysis {
    val residueObservable = AUDITPATCH_RESIDUE_RULES.none { rule ->
        PathStat.of(rule.path) == PathState.NOT_OBSERVABLE
    }
    val residueHits = findAuditResidueHits()
    val runtimeProbe = auditRuntimeProbe.inspect()
    val notes = buildAuditNotes(
        runtimeProbe = runtimeProbe,
        residueHitsFound = residueHits.isNotEmpty(),
        residueObservable = residueObservable,
    )

    val state = when {
        runtimeProbe.hits.isNotEmpty() -> SelinuxAuditIntegrityState.TAMPERED
        runtimeProbe.sideChannelHits.isNotEmpty() ||
                runtimeProbe.suspiciousActorHits.isNotEmpty() -> SelinuxAuditIntegrityState.EXPOSED
        residueHits.isNotEmpty() -> SelinuxAuditIntegrityState.RESIDUE
        else -> SelinuxAuditIntegrityState.INCONCLUSIVE
    }

    return SelinuxAuditIntegrityAnalysis(
        state = state,
        residueHits = residueHits,
        residueObservable = residueObservable,
        runtimeHits = runtimeProbe.hits,
        sideChannelHits = runtimeProbe.sideChannelHits,
        suspiciousActorHits = runtimeProbe.suspiciousActorHits,
        logcatChecked = runtimeProbe.logcatChecked,
        directProbeUsed = runtimeProbe.directProbeUsed,
        notes = notes,
    )
}

private fun findAuditResidueHits(): List<SelinuxAuditEvidence> {
    return AUDITPATCH_RESIDUE_RULES.mapNotNull { rule ->
        val target = File(rule.path)
        runCatching {
            if (PathStat.of(rule.path) != PathState.PRESENT) {
                return@mapNotNull null
            }
            residueEvidence(rule, summarizeAuditResidue(target))
        }.getOrNull()
    }
}

private fun summarizeAuditResidue(target: File): String? {
    return if (target.isFile && target.canRead()) {
        runCatching {
            target.readText()
                .replace("\n", " | ")
                .replace("\r", "")
                .trimToPreview()
        }.getOrNull()
    } else {
        null
    }
}

private fun String.trimToPreview(
    maxLength: Int = 180,
): String {
    val normalized = replace(Regex("\\s+"), " ").trim()
    return if (normalized.length <= maxLength) {
        normalized
    } else {
        normalized.take(maxLength - 3).trimEnd() + "..."
    }
}
