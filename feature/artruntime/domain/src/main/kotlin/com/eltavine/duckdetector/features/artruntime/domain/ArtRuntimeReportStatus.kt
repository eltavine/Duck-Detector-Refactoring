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

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.DomainVerdict

/**
 * The verdict of an ART Runtime scan.
 *
 * Danger requires high-confidence evidence (pure-Java framework `Modifier.NATIVE` hook, non-zero
 * `TracerPid`, JDWP attached on a non-debuggable build, or a specific agent event loop). Reduced
 * probe visibility stays informational rather than reading as clean.
 */
fun ArtRuntimeReport.toPackedDomainVerdict(): Int = when (stage) {
    ArtRuntimeStage.LOADING -> DomainVerdict.SUPPORT
    ArtRuntimeStage.FAILED -> DomainVerdict.ERROR
    ArtRuntimeStage.READY -> when {
        dangerCount > 0 -> DomainVerdict.DANGER
        warningCount > 0 -> DomainVerdict.WARNING
        hasReducedCoverage -> DomainVerdict.SUPPORT
        else -> DomainVerdict.ALL_CLEAR
    }
}

fun ArtRuntimeReport.toDetectorStatus(): DetectorStatus = DomainVerdict.toStatus(toPackedDomainVerdict())
