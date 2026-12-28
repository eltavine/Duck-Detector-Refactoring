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

package com.eltavine.duckdetector.features.dangerousapps.presentation.copy

import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPackageControlBusyDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPackageControlDeadlineDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPlatformFailureDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompChildEndedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompInstallRefusedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompInstallReturnedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompQueryIncompleteDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompQueryOutcome
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompUidEvidence
import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey as Key
import org.junit.Test

class DangerousAppsRuntimePhaseCopyMapperTest {
    @Test
    fun `typed seccomp phase details nested inside localized evidence copy`() {
        val seccomp = runtimeBehaviorDetails().filterIsInstance<HmaSeccompDetail>()
        assertMessage(
            seccomp.single { it.phaseDetail is HmaSeccompInstallReturnedDetail }.seccompCopyText(),
            Key.HMA_SECCOMP_UNSUPPORTED,
            nested(
                message(
                    Key.HMA_SECCOMP_PHASE_INSTALL_RETURNED,
                    rawArg("22"),
                    rawArg("EINVAL"),
                ),
            ),
            rawArg("6"),
            rawArg("6"),
        )
        assertMessage(
            seccomp.single { it.phaseDetail is HmaSeccompInstallRefusedDetail }.seccompCopyText(),
            Key.HMA_SECCOMP_RESTRICTED,
            nested(
                message(
                    Key.HMA_SECCOMP_PHASE_INSTALL_REFUSED,
                    rawArg("1"),
                    rawArg("EPERM"),
                ),
            ),
            rawArg("6"),
            rawArg("6"),
        )
        assertMessage(
            seccomp.single { it.phaseDetail is HmaSeccompChildEndedDetail }.seccompCopyText(),
            Key.HMA_SECCOMP_FAILED,
            nested(message(Key.HMA_SECCOMP_PHASE_CHILD_ENDED, rawArg("9"))),
            rawArg("6"),
            rawArg("6"),
        )
    }

    @Test
    fun `every seccomp query outcome maps to its own localized label`() {
        val expected = mapOf(
            HmaSeccompQueryOutcome.COMPLETED to Key.HMA_SECCOMP_QUERY_COMPLETED,
            HmaSeccompQueryOutcome.TRAPPED to Key.HMA_SECCOMP_QUERY_TRAPPED,
            HmaSeccompQueryOutcome.SIGNALED to Key.HMA_SECCOMP_QUERY_SIGNALED,
            HmaSeccompQueryOutcome.TIMEOUT to Key.HMA_SECCOMP_QUERY_TIMEOUT,
            HmaSeccompQueryOutcome.FAILURE to Key.HMA_SECCOMP_QUERY_FAILURE,
            HmaSeccompQueryOutcome.NOT_RUN to Key.HMA_SECCOMP_QUERY_NOT_RUN,
            HmaSeccompQueryOutcome.UNKNOWN to Key.HMA_SECCOMP_QUERY_UNKNOWN,
        )
        val details = runtimeBehaviorDetails().filterIsInstance<HmaSeccompDetail>()
            .mapNotNull { detail -> detail.phaseDetail as? HmaSeccompQueryIncompleteDetail }
        for ((outcome, labelKey) in expected) {
            val detail = details.single { it.outcome == outcome }
            assertMessage(
                seccompFor(detail).seccompCopyText(),
                Key.HMA_SECCOMP_INCOMPLETE,
                nested(
                    message(
                        Key.HMA_SECCOMP_PHASE_QUERY_INCOMPLETE,
                        nested(message(labelKey)),
                        rawArg("7"),
                        rawArg("1"),
                        rawArg("8"),
                    ),
                ),
                rawArg("6"),
                rawArg("6"),
            )
        }
    }

    @Test
    fun `legacy seccomp observations keep their raw detail fallback`() {
        val seccomp = runtimeBehaviorDetails().filterIsInstance<HmaSeccompDetail>()
        val unsupported = seccomp.single {
            it.evidence == HmaSeccompUidEvidence.UNSUPPORTED && it.phaseDetail == null
        }
        assertMessage(
            unsupported.seccompCopyText(),
            Key.HMA_SECCOMP_UNSUPPORTED,
            rawArg("native detail"),
            rawArg("6"),
            rawArg("6"),
        )
        val incomplete = seccomp.single {
            it.evidence == HmaSeccompUidEvidence.INCOMPLETE && it.phaseDetail == null
        }
        assertMessage(
            incomplete.seccompCopyText(),
            Key.HMA_SECCOMP_INCOMPLETE,
            rawArg("native detail"),
            rawArg("6"),
            rawArg("6"),
        )
    }

    @Test
    fun `package control explanations are typed while platform failure names stay raw`() {
        assertMessage(
            HmaPackageControlBusyDetail.copyText(),
            Key.HMA_BEHAVIOR_PACKAGE_CONTROL_BUSY,
        )
        assertMessage(
            HmaPackageControlDeadlineDetail.copyText(),
            Key.HMA_BEHAVIOR_PACKAGE_CONTROL_DEADLINE,
        )
        assertLiteral(
            HmaPlatformFailureDetail("java.util.concurrent.TimeoutException").copyText(),
            "java.util.concurrent.TimeoutException",
        )
    }

    private fun seccompFor(detail: HmaSeccompQueryIncompleteDetail): HmaSeccompDetail =
        runtimeBehaviorDetails().filterIsInstance<HmaSeccompDetail>()
            .single { it.phaseDetail == detail }
}
