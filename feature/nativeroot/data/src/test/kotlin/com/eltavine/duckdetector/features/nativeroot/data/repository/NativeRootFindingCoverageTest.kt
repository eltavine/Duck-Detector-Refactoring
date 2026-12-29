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

package com.eltavine.duckdetector.features.nativeroot.data.repository

import com.eltavine.duckdetector.features.nativeroot.data.native.NativeRootNativeFinding
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingCoverage
import org.junit.Assert.assertEquals
import org.junit.Test

class NativeRootFindingCoverageTest {

    private val repository = NativeRootRepository()

    @Test
    fun `unavailable native timing findings preserve reduced coverage`() {
        val cases = listOf(
            "NativeTest APatch timing" to "Unavailable",
            "NativeTest APatch mincore" to "Unavailable",
            "Procfs child atime observation" to "Unavailable",
            "statx/fstatat latency unavailable" to "Unavailable",
            "statx/fstatat latency unavailable" to "Inconclusive",
        )

        for ((index, entry) in cases.withIndex()) {
            val (label, value) = entry
            val finding = repository.run {
                NativeRootNativeFinding(
                    group = "SYSCALL",
                    severity = "INFO",
                    label = label,
                    value = value,
                    detail = "fixture",
                ).toDomainFinding(index)
            }

            assertEquals(
                if (value == "Inconclusive") {
                    NativeRootFindingCoverage.COVERAGE_LIMITED
                } else {
                    NativeRootFindingCoverage.UNAVAILABLE
                },
                finding.withTypedSemantics().coverage,
            )
        }
    }

    @Test
    fun `unsupported native timing findings do not become coverage gaps`() {
        for ((index, label) in listOf(
            "NativeTest APatch timing",
            "NativeTest APatch mincore",
            "statx/fstatat latency unavailable",
        ).withIndex()) {
            val finding = repository.run {
                NativeRootNativeFinding(
                    group = "SYSCALL",
                    severity = "INFO",
                    label = label,
                    value = if (label.startsWith("statx")) "Unsupported Android" else "Unsupported ABI",
                    detail = "fixture",
                ).toDomainFinding(index)
            }

            assertEquals(NativeRootFindingCoverage.NONE, finding.withTypedSemantics().coverage)
        }
    }
}
