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

import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.native.NativeArtMethodIntegrityBridge as Art
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.core.report.ReportRow
import com.eltavine.duckdetector.core.ui.detector.AuditRowSeverity
import com.eltavine.duckdetector.core.ui.detector.CardAudit
import com.eltavine.duckdetector.core.ui.detector.CardAuditResult
import com.eltavine.duckdetector.core.ui.detector.SharedAuditReport
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/**
 * One worker per dashboard. Keep blocking JNI and thread sampling out of the UI dispatcher.
 * Shared runtime ART checks and thread-stack sampling are cached per [ScanEpoch] so each
 * scan reports shared observations once instead of attributing them to whichever card finishes.
 */
internal class CardIntegrityAudit(
    private val worker: CoroutineDispatcher = Dispatchers.Default.limitedParallelism(1),
    private val scopedMethods: (Array<Class<*>>, Array<Class<*>>) -> Art.ScopedArtAuditFlags =
        { cards, shared -> Art.auditSelfArtMethodsScoped(cards, shared) },
    private val stack: (ClassLoader) -> StackAuditResult = StackIntegrityGuard::inspectCurrentStack,
) : CardAudit {

    private data class CachedSharedAudit(
        val auditedShared: MutableSet<Class<*>>,
        var sharedArtFlags: Int?,
        var sharedArtRow: ReportRow,
        var sharedArtSeverity: AuditRowSeverity,
        val framesRow: ReportRow,
        val framesSeverity: AuditRowSeverity,
    )

    private val sharedCache = object : LinkedHashMap<Long, CachedSharedAudit>(4, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, CachedSharedAudit>?): Boolean =
            size > MAX_CACHED_EPOCHS
    }

    override suspend fun inspect(
        auditedClasses: List<Class<*>>,
        sharedClasses: List<Class<*>>,
    ): CardAuditResult = withContext(worker) {
        val epochId = currentCoroutineContext()[ScanEpoch]?.id
        val cardTargets = auditedClasses.distinct().toTypedArray()
        val effectiveShared = (sharedClasses + defaultSharedClasses).distinct()
        val cached = epochId?.let(sharedCache::get)

        val sharedToSend = when {
            cached == null -> effectiveShared.toTypedArray()
            effectiveShared.any { it !in cached.auditedShared } -> effectiveShared.toTypedArray()
            else -> emptyArray()
        }

        val artPair = observeScopedArt(cardTargets, sharedToSend, cached)
        currentCoroutineContext().ensureActive()

        val (framesRow, framesSeverity) = if (cached != null) {
            cached.framesRow to cached.framesSeverity
        } else {
            observeStack {
                val loader = auditedClasses.firstNotNullOfOrNull { it.classLoader }
                    ?: sharedClasses.firstNotNullOfOrNull { it.classLoader }
                    ?: CardIntegrityAudit::class.java.classLoader
                    ?: return@observeStack ReportRow("Stack class resolution", "Unavailable") to AuditRowSeverity.UNAVAILABLE
                stackRow(stack(loader))
            }
        }

        if (epochId != null) {
            if (cached == null) {
                sharedCache[epochId] = CachedSharedAudit(
                    auditedShared = if (artPair.rawSharedFlags != null) effectiveShared.toMutableSet() else mutableSetOf(),
                    sharedArtFlags = artPair.rawSharedFlags,
                    sharedArtRow = artPair.sharedRow,
                    sharedArtSeverity = artPair.sharedSeverity,
                    framesRow = framesRow,
                    framesSeverity = framesSeverity,
                )
            } else if (artPair.rawSharedFlags != null) {
                cached.auditedShared.addAll(effectiveShared)
                cached.sharedArtFlags = artPair.rawSharedFlags
                cached.sharedArtRow = artPair.sharedRow
                cached.sharedArtSeverity = artPair.sharedSeverity
            }
        }

        CardAuditResult(
            block = ReportBlock.Rows("Card integrity observations", listOf(artPair.cardRow)),
            needsReview = artPair.cardSeverity == AuditRowSeverity.REVIEW,
            sharedReport = SharedAuditReport(
                block = ReportBlock.Rows(
                    "Shared runtime integrity observations",
                    listOf(artPair.sharedRow, framesRow),
                ),
                severities = mapOf(
                    artPair.sharedRow.label to artPair.sharedSeverity,
                    framesRow.label to framesSeverity,
                ),
            ),
            sharedNeedsReview = artPair.sharedSeverity == AuditRowSeverity.REVIEW ||
                framesSeverity == AuditRowSeverity.REVIEW,
        )
    }

    private data class ArtObservationPair(
        val cardRow: ReportRow,
        val cardSeverity: AuditRowSeverity,
        val sharedRow: ReportRow,
        val sharedSeverity: AuditRowSeverity,
        val rawSharedFlags: Int?,
    )

    private fun observeScopedArt(
        cardTargets: Array<Class<*>>,
        sharedToSend: Array<Class<*>>,
        cached: CachedSharedAudit?,
    ): ArtObservationPair = try {
        val scoped = scopedMethods(cardTargets, sharedToSend)
        val mergedSharedFlags = (cached?.sharedArtFlags ?: Art.FLAG_NONE) or scoped.sharedFlags
        val cardObs = methodRow(scoped.targetFlags)
        val sharedObs = methodRow(mergedSharedFlags)
        ArtObservationPair(cardObs.first, cardObs.second, sharedObs.first, sharedObs.second, mergedSharedFlags)
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: SecurityException) {
        artFailurePair("Access restricted", cached)
    } catch (_: LinkageError) {
        artFailurePair("Unavailable", cached)
    } catch (_: RuntimeException) {
        artFailurePair("Unavailable", cached)
    }

    private fun artFailurePair(status: String, cached: CachedSharedAudit?): ArtObservationPair =
        ArtObservationPair(
            cardRow = ReportRow("ART methods", status),
            cardSeverity = AuditRowSeverity.UNAVAILABLE,
            sharedRow = cached?.sharedArtRow ?: ReportRow("ART methods", status),
            sharedSeverity = cached?.sharedArtSeverity ?: AuditRowSeverity.UNAVAILABLE,
            rawSharedFlags = cached?.sharedArtFlags,
        )

    private inline fun observeStack(collect: () -> Pair<ReportRow, AuditRowSeverity>): Pair<ReportRow, AuditRowSeverity> = try {
        collect()
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: SecurityException) {
        ReportRow("Stack class resolution", "Access restricted") to AuditRowSeverity.UNAVAILABLE
    } catch (_: LinkageError) {
        ReportRow("Stack class resolution", "Unavailable") to AuditRowSeverity.UNAVAILABLE
    } catch (_: RuntimeException) {
        ReportRow("Stack class resolution", "Unavailable") to AuditRowSeverity.UNAVAILABLE
    }

    private fun methodRow(flags: Int): Pair<ReportRow, AuditRowSeverity> {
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
        val (coverage, severity) = when {
            flags and Art.FLAG_UNAVAILABLE != 0 -> "Unavailable" to AuditRowSeverity.UNAVAILABLE
            flags and Art.FLAG_UNSUPPORTED != 0 -> "Unsupported runtime or layout" to AuditRowSeverity.UNAVAILABLE
            observations.isNotEmpty() -> (if (flags and Art.FLAG_PARTIAL != 0) "Review (partial coverage)" else "Review") to
                AuditRowSeverity.REVIEW
            flags and Art.FLAG_PARTIAL != 0 -> "Partial coverage" to AuditRowSeverity.INCONCLUSIVE
            flags == Art.FLAG_NONE -> "No indicators observed" to AuditRowSeverity.CLEAN
            else -> "Inconclusive" to AuditRowSeverity.INCONCLUSIVE
        }
        return ReportRow("ART methods", coverage, observations.takeIf { it.isNotEmpty() }?.joinToString()) to severity
    }

    private fun stackRow(result: StackAuditResult): Pair<ReportRow, AuditRowSeverity> = with(result) {
        val (coverage, severity) = when {
            foreign > 0 && unexpectedNativeFrames > 0 ->
                "Resolution outside loader chain and unexpected native frame" to AuditRowSeverity.REVIEW
            foreign > 0 -> "Resolution outside loader chain" to AuditRowSeverity.REVIEW
            unexpectedNativeFrames > 0 -> "Unexpected native frame" to AuditRowSeverity.REVIEW
            restricted > 0 -> "Access restricted" to AuditRowSeverity.UNAVAILABLE
            truncated || unavailable > 0 || unresolved > 0 || emptyStacks > 0 || unverifiedOutside > 0 ->
                "Inconclusive" to AuditRowSeverity.INCONCLUSIVE
            resolved == 0 && sharedLibrary == 0 -> "No eligible frames" to AuditRowSeverity.CLEAN
            else -> "No loader mismatch observed" to AuditRowSeverity.CLEAN
        }
        val nativeSuffix = if (unexpectedNativeFrames > 0) {
            " $unexpectedNativeFrames unexpected native frames."
        } else {
            ""
        }
        val truncatedSuffix = if (truncated) " Sampling limit reached." else ""
        // Do not include stack traces, runtime class names or thread names in shared exports.
        return ReportRow(
            "Stack class resolution",
            coverage,
            "Of the sampled names, $resolved resolved in chain, $sharedLibrary shared-library, " +
                "$unverifiedOutside unverified outside, $foreign outside, $unresolved unresolved, " +
                "$restricted restricted, $unavailable unavailable. $emptyStacks empty stacks." +
                nativeSuffix + truncatedSuffix,
        ) to severity
    }

    private companion object {
        const val MAX_CACHED_EPOCHS = 4
        val defaultSharedClasses: List<Class<*>> = listOf(
            CardIntegrityAudit::class.java,
            StackIntegrityGuard::class.java,
        )
    }
}
