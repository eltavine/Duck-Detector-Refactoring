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

package com.eltavine.duckdetector.features.selinux.domain.copy


enum class SelinuxAvcCopyKey : SelinuxCopyKey {
    EXPLANATION_ONE_TWO,
    EXPLANATION_TWO_TWO,
    EXPLANATION_ONE_ONE,
    EXPLANATION_UNCLASSIFIED,
    EXPLANATION_TIMING_ONLY,
    EXPLANATION_PERMISSION_LIMITED,
    EXPLANATION_UNSUPPORTED,
    EXPLANATION_INCONCLUSIVE,
    EXPLANATION_UNAVAILABLE,
    EXPLANATION_NOT_COLLECTED,
    ROW_COLLECTION_FAILED,
    ROW_RETAINED,
    ROW_STEP,
    ROW_UNEXPECTED_WRITE,
    ROW_IDENTITY_CHANGED,
    ROW_CPU,
    ROW_ROUNDS,
    ROW_RATE_A,
    ROW_RATE_B,
    ROW_TIMING,
    ROW_TIMING_NOTE,
}
