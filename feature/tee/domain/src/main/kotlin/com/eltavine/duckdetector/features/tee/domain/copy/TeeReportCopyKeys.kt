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

package com.eltavine.duckdetector.features.tee.domain.copy

/** Headline and summary templates produced with the report verdict. */
enum class TeeReportCopyKey : TeeCopyKey {
    HEADLINE_CONSISTENT_REVIEW,
    HEADLINE_CONSISTENT_NATIVE_UNAVAILABLE,
    HEADLINE_CONSISTENT_COVERAGE_LIMITED,
    HEADLINE_CONSISTENT,
    HEADLINE_TAMPERED,
    HEADLINE_SUSPICIOUS,
    HEADLINE_BROKEN,
    HEADLINE_INCONCLUSIVE,
    HEADLINE_LOADING,
    HEADLINE_FAILED,
    SUMMARY_CONSISTENT_WITH_INDICATOR,
    SUMMARY_CONSISTENT_COVERAGE_LIMITED,
    SUMMARY_CONSISTENT_NATIVE_AVAILABLE,
    SUMMARY_CONSISTENT_NATIVE_UNAVAILABLE,
    SUMMARY_TAMPERED_FALLBACK,
    SUMMARY_SUSPICIOUS_FALLBACK,
    SUMMARY_BROKEN_FALLBACK,
    SUMMARY_INCONCLUSIVE,
    SUMMARY_LOADING,
}

/** Collapsed one-line summary for verdicts whose text is not count-dependent. */
enum class TeeCollapsedCopyKey : TeeCopyKey {
    CONSISTENT_LOCAL_REVIEW,
    CONSISTENT_NATIVE_UNAVAILABLE,
    CONSISTENT_COVERAGE_LIMITED,
    CONSISTENT_ALIGNED,
    BROKEN,
    INCONCLUSIVE,
    LOADING,
    FAILED,
}

/** Collapsed one-line summary for verdicts that lead with an anomaly count. */
enum class TeeAnomalyCountCopyKey : TeePluralCopyKey {
    TAMPERED,
    SUSPICIOUS,
}
