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

package com.eltavine.duckdetector.integrity

import com.eltavine.duckdetector.core.native.NativeArtMethodIntegrityBridge as Art
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.core.report.ReportRow
import com.eltavine.duckdetector.core.ui.detector.CardAudit
import com.eltavine.duckdetector.core.ui.detector.CardAuditResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/** One worker per dashboard. Keep blocking JNI and thread sampling out of the UI dispatcher. */
internal class CardIntegrityAudit(
    private val worker: CoroutineDispatcher = Dispatchers.Default.limitedParallelism(1),
    private val methods: (Array<Class<*>>) -> Int = { Art.auditSelfArtMethods(it) },
    private val stack: (ClassLoader) -> StackAuditResult = StackIntegrityGuard::inspectCurrentStack,
) : CardAudit {
    override suspend fun inspect(auditedClasses: List<Class<*>>): CardAuditResult = withContext(worker) {
        val targetClasses = (auditedClasses + listOf(
            CardIntegrityAudit::class.java,
            StackIntegrityGuard::class.java,
        )).distinct().toTypedArray()

        var artFlagged = false
        val art = observe("ART methods") {
            val flags = methods(targetClasses)
            val obs = methodRow(flags)
            artFlagged = obs.second
            obs.first
        }
        currentCoroutineContext().ensureActive()
        var stackFlagged = false
        val frames = observe("Stack class resolution") {
            val loader = auditedClasses.firstNotNullOfOrNull { it.classLoader }
                ?: CardIntegrityAudit::class.java.classLoader
                ?: return@observe ReportRow("Stack class resolution", "Unavailable")
            val result = stack(loader)
            stackFlagged = result.foreign > 0 || result.unexpectedNativeFrames > 0
            stackRow(result)
        }
        CardAuditResult(
            block = ReportBlock.Rows("Card integrity observations", listOf(art, frames)),
            needsReview = artFlagged || stackFlagged,
        )
    }

    private inline fun observe(label: String, collect: () -> ReportRow): ReportRow = try {
        collect()
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: SecurityException) {
        ReportRow(label, "Access restricted")
    } catch (_: LinkageError) {
        ReportRow(label, "Unavailable")
    } catch (_: RuntimeException) {
        ReportRow(label, "Unavailable")
    }

    private fun methodRow(flags: Int): Pair<ReportRow, Boolean> {
        val observations = buildList {
            if (flags and Art.FLAG_NATIVE_JNI_REDIRECT != 0) add("JNI target mismatch")
            if (flags and Art.FLAG_UNEXPECTED_NATIVE != 0) add("unexpected native modifier")
            if (flags and Art.FLAG_GENERIC_JNI_TRAMPOLINE != 0) add("generic JNI trampoline")
            if (flags and Art.FLAG_HOOK_LIBRARY_TARGET != 0) add("hook library name match")
            if (flags and Art.FLAG_SUSPICIOUS_EXEC_MAPPING != 0) add("anonymous or memfd executable target")
            if (flags and Art.FLAG_WEAK_SIGNAL_COMBO != 0) add("additional compiler flags")
            if (flags and Art.FLAG_DECLARING_CLASS_MISMATCH != 0) add("declaring class mismatch")
            if (flags and Art.FLAG_CALIBRATION_TAMPERED != 0) add("anchor calibration anomaly")
            if (flags and Art.FLAG_WRITABLE_EXEC_MAPPING != 0) add("writable executable target")
            if (flags and Art.FLAG_JIT_COMPILER_CONTRADICTION != 0) add("JIT compiler flag contradiction")
        }
        val coverage = when {
            flags and Art.FLAG_UNAVAILABLE != 0 -> "Unavailable"
            flags and Art.FLAG_UNSUPPORTED != 0 -> "Unsupported runtime or layout"
            observations.isNotEmpty() -> if (flags and Art.FLAG_PARTIAL != 0) {
                "Review (partial coverage)"
            } else {
                "Review"
            }
            flags and Art.FLAG_PARTIAL != 0 -> "Partial coverage"
            flags == Art.FLAG_NONE -> "No indicators observed"
            else -> "Inconclusive"
        }
        return ReportRow("ART methods", coverage, observations.takeIf { it.isNotEmpty() }?.joinToString()) to
            observations.isNotEmpty()
    }

    private fun stackRow(result: StackAuditResult): ReportRow = with(result) {
        val coverage = when {
            foreign > 0 && unexpectedNativeFrames > 0 ->
                "Resolution outside loader chain and unexpected native frame"
            foreign > 0 -> "Resolution outside loader chain"
            unexpectedNativeFrames > 0 -> "Unexpected native frame"
            restricted > 0 -> "Access restricted"
            truncated || unavailable > 0 || unresolved > 0 || emptyStacks > 0 -> "Inconclusive"
            resolved == 0 -> "No eligible frames"
            else -> "No loader mismatch observed"
        }
        val nativeSuffix = if (unexpectedNativeFrames > 0) {
            " $unexpectedNativeFrames unexpected native frames."
        } else {
            ""
        }
        val truncatedSuffix = if (truncated) " Sampling limit reached." else ""
        // Do not include stack traces, runtime class names or thread names in shared exports.
        ReportRow(
            "Stack class resolution",
            coverage,
            "Of the sampled names, $resolved resolved in chain, $foreign outside, $unresolved unresolved, " +
                "$restricted restricted, $unavailable unavailable. $emptyStacks empty stacks." +
                nativeSuffix + truncatedSuffix,
        )
    }
}
