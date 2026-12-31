// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.domain

enum class ProcfsTimingState(val label: String) {
    OBSERVED("Earlier maps ctime"),
    NOT_OBSERVED("Later maps ctime"),
    INCONCLUSIVE("Inconclusive"),
    UNSUPPORTED("Unsupported"),
    PERMISSION_LIMITED("Permission limited"),
    UNAVAILABLE("Unavailable"),
}

/** Only the ordering of two cached inode timestamps is observable. Inode numbers are context. */
sealed interface ProcfsTimingSample {
    val state: ProcfsTimingState

    data class Pair(
        val referenceNs: Long,
        val mapsNs: Long,
        val referenceInode: Long,
        val mapsInode: Long,
    ) : ProcfsTimingSample {
        override val state: ProcfsTimingState
            get() = when {
                referenceNs <= 0 || mapsNs <= 0 || referenceInode <= 0 || mapsInode <= 0 ||
                    referenceInode == mapsInode -> ProcfsTimingState.UNAVAILABLE
                mapsNs < referenceNs -> ProcfsTimingState.OBSERVED
                mapsNs > referenceNs -> ProcfsTimingState.NOT_OBSERVED
                else -> ProcfsTimingState.INCONCLUSIVE
            }
    }

    data class ReferenceMissing(val errno: Int) : ProcfsTimingSample {
        override val state = ProcfsTimingState.UNSUPPORTED
    }

    data class Denied(val reference: Boolean, val errno: Int) : ProcfsTimingSample {
        override val state = ProcfsTimingState.PERMISSION_LIMITED
    }

    data class Unavailable(val reference: Boolean? = null, val errno: Int = 0) : ProcfsTimingSample {
        override val state = ProcfsTimingState.UNAVAILABLE
    }
}

data class StartupProcfsTiming(
    val plain: List<ProcfsTimingSample>,
    val appZygote: List<ProcfsTimingSample>,
    val ordinary: List<ProcfsTimingSample>,
) {
    // No voting or trusted process role. Only summarize an ordering shared by all six snapshots.
    val state: ProcfsTimingState
        get() {
            val groups = listOf(plain, appZygote, ordinary)
            if (groups.any { it.size != 2 }) return ProcfsTimingState.UNAVAILABLE
            val states = groups.flatten().map { it.state }.toSet()
            return when {
                ProcfsTimingState.UNAVAILABLE in states -> ProcfsTimingState.UNAVAILABLE
                ProcfsTimingState.PERMISSION_LIMITED in states -> ProcfsTimingState.PERMISSION_LIMITED
                else -> states.singleOrNull() ?: ProcfsTimingState.INCONCLUSIVE
            }
        }

    val commonMissingReference: ProcfsTimingSample.ReferenceMissing?
        get() = if (state == ProcfsTimingState.UNSUPPORTED) {
            (plain + appZygote + ordinary).distinct().singleOrNull() as? ProcfsTimingSample.ReferenceMissing
        } else null

    companion object {
        fun from(io: ZygiskStartupReadObservation): StartupProcfsTiming {
            val all = io.plainSamples + io.appZygoteSamples + io.ordinarySamples
            val pidCounts = all.groupingBy { it.pid }.eachCount()
            fun group(samples: List<StartupReadSample>) = samples.map {
                if (it.pid <= 1 || pidCounts[it.pid] != 1) ProcfsTimingSample.Unavailable() else it.procfs
            }
            return StartupProcfsTiming(group(io.plainSamples), group(io.appZygoteSamples), group(io.ordinarySamples))
        }
    }
}

/** Numeric detail shared by localized rows and the canonical report. */
fun ProcfsTimingSample.measurement(): String {
    fun error(reference: Boolean?, errno: Int): String = when (reference) {
        null -> ""
        true -> "numa_maps"
        false -> "maps"
    } + if (errno > 0) " errno=$errno" else ""

    return when (this) {
        is ProcfsTimingSample.Pair -> if (state == ProcfsTimingState.UNAVAILABLE) "" else
            "${referenceNs - mapsNs} ns · ino $referenceInode/$mapsInode"
        is ProcfsTimingSample.ReferenceMissing -> error(true, errno)
        is ProcfsTimingSample.Denied -> error(reference, errno)
        is ProcfsTimingSample.Unavailable -> error(reference, errno)
    }
}
