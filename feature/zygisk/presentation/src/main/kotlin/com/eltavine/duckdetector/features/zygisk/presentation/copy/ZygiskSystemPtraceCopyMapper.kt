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

package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.zygisk.domain.SystemPtraceObservation
import com.eltavine.duckdetector.features.zygisk.domain.SystemPtraceVerdict
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskDetailRowCopy
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskRowIcon

internal class ZygiskSystemPtraceCopyMapper {
    fun map(observation: SystemPtraceObservation): List<ZygiskDetailRowCopy> {
        if (!observation.requested) return emptyList()
        val analysis = observation.analysis
        return analysis.targets.map { result ->
            val lines = mutableListOf<UiText>()
            when (result.verdict) {
                SystemPtraceVerdict.TRACED -> lines += text(
                    ZygiskCopyKey.PTRACE_DETAIL_TRACED,
                    count(result.tracedThreads),
                    count(result.threads),
                )
                SystemPtraceVerdict.UNTRACED -> lines += text(
                    ZygiskCopyKey.PTRACE_DETAIL_UNTRACED,
                    count(result.threads),
                )
                else -> lines += text(ZygiskCopyKey.PTRACE_DETAIL_INDETERMINATE)
            }
            lines += text(
                ZygiskCopyKey.PTRACE_DETAIL_PID,
                raw(result.pid.toString()),
                raw(observation.api.toString()),
                raw(result.reads.toString()),
            )
            lines += text(
                ZygiskCopyKey.PTRACE_DETAIL_CONTROLS,
                raw(observation.baseline.toString()),
                raw(observation.tracedControl.toString()),
            )
            lines += text(
                ZygiskCopyKey.PTRACE_DETAIL_CALIBRATION,
                raw(observation.calibrationThreads.toString()),
                raw(observation.calibrationReads.toString()),
                raw(analysis.perThread.toString()),
            )
            if (observation.error.isNotBlank()) {
                lines += text(ZygiskCopyKey.PTRACE_DETAIL_COLLECTION, raw(observation.error))
            }
            lines += text(ZygiskCopyKey.PTRACE_DETAIL_METHOD)
            ZygiskDetailRowCopy(
                label = text(ZygiskCopyKey.PTRACE_LABEL, raw(result.target.label)),
                value = verdict(result.verdict),
                status = result.status,
                detail = lines,
                icon = ZygiskRowIcon.CROSS_PROCESS,
            )
        }
    }

    private fun verdict(value: SystemPtraceVerdict): UiText = when (value) {
        SystemPtraceVerdict.UNAVAILABLE -> text(ZygiskCopyKey.VALUE_UNAVAILABLE)
        SystemPtraceVerdict.UNSUPPORTED -> text(ZygiskCopyKey.PTRACE_VERDICT_UNSUPPORTED)
        SystemPtraceVerdict.CONTROL_FAILED -> text(ZygiskCopyKey.PTRACE_VERDICT_CONTROL_FAILED)
        SystemPtraceVerdict.CALIBRATION_FAILED -> text(ZygiskCopyKey.PTRACE_VERDICT_CALIBRATION_FAILED)
        SystemPtraceVerdict.UNSTABLE -> text(ZygiskCopyKey.PTRACE_VERDICT_UNSTABLE)
        SystemPtraceVerdict.AMBIGUOUS -> text(ZygiskCopyKey.PTRACE_VERDICT_AMBIGUOUS)
        SystemPtraceVerdict.UNTRACED -> text(ZygiskCopyKey.PTRACE_VERDICT_UNTRACED)
        SystemPtraceVerdict.TRACED -> text(ZygiskCopyKey.PTRACE_VERDICT_TRACED)
    }
}
