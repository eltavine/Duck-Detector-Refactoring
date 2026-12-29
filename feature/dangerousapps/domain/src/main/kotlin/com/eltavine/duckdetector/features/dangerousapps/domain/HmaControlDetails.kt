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

package com.eltavine.duckdetector.features.dangerousapps.domain

sealed interface HmaPackageControlDetail : HmaBehaviorDetail {
    data object StrictModeNotApplicable : HmaPackageControlDetail {
        override fun english(): String = "StrictMode observation not applicable."
    }

    data object StrictModeNoEligible : HmaPackageControlDetail {
        override fun english(): String =
            "No eligible StrictMode stack was supplied. Remote frames unevaluated."
    }

    data class StrictModeObserved(
        val evaluated: Int,
        val hints: Int,
        val hintedQueries: Int,
    ) : HmaPackageControlDetail {
        override fun english(): String =
            "Service-like StrictMode stacks=$evaluated, bridge markers=$hints across $hintedQueries queries. Origin and module unknown."
    }

    data class PackageReplies(val replies: List<String>) : HmaPackageControlDetail {
        override fun english(): String =
            "Self / two independent random names / self: ${replies.joinToString()}. " +
                "Unexpected replies do not establish installation or a specific hiding module."
    }
}

sealed interface HmaExceptionDetail : HmaBehaviorDetail {
    data class ControlOutcomes(
        val before: HmaCallOutcome,
        val after: HmaCallOutcome,
    ) : HmaExceptionDetail {
        override fun english(): String =
            "Caller-package control outcomes: ${before.name} / ${after.name}; both must throw SecurityException."
    }

    data class Mismatch(
        val checked: Int,
        val mismatches: Int,
        val outcomes: List<HmaOutcomeCount>,
    ) : HmaExceptionDetail {
        override fun english(): String =
            "$checked package(s) checked twice between permission controls; " +
                "$mismatches repeated exception mismatch(es). Outcomes: " +
                outcomes.joinToString { "${it.outcome.name}=${it.count}" } + "."
    }
}

data class HmaOutcomeCount(val outcome: HmaCallOutcome, val count: Int)
