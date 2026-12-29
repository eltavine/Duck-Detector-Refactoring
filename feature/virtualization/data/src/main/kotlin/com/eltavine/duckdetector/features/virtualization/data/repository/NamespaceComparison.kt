// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.virtualization.data.repository

import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessProfile
import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessSnapshot
import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationNativeSnapshot
import com.eltavine.duckdetector.features.virtualization.data.probes.UidIdentityProbeResult
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationMethodOutcome
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationMethodResult
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignal
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.domain.countArg
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.rawArg
import com.eltavine.duckdetector.features.virtualization.domain.textArg
import java.io.File
import java.io.IOException

internal fun readPidStatus(): String? = try {
    File("/proc/self/status").useLines { lines ->
        lines.filter { it.startsWith("NStgid:") || it.startsWith("NSpid:") }.joinToString("\n")
    }
} catch (_: IOException) {
    null
} catch (_: SecurityException) {
    null
}

// For /proc/self/status the leader's TID and TGID vectors must agree in each visible namespace.
internal fun pidDepth(status: String?): Int? {
    fun field(prefix: String): List<Int>? {
        val raw = status?.lineSequence()?.singleOrNull { it.startsWith(prefix) } ?: return null
        return raw.removePrefix(prefix).trim().split(Regex("""\s+""")).map {
            if (it.any { c -> c !in '0'..'9' }) return null
            it.toIntOrNull()?.takeIf { id -> id > 0 } ?: return null
        }
    }
    val pids = field("NSpid:") ?: return null
    return pids.size.takeIf { it in 1..33 && pids == field("NStgid:") }
}

internal data class NamespaceComparison(
    val methods: List<VirtualizationMethodResult>,
    val signals: List<VirtualizationSignal>,
) {
    val limited get() = methods.any { it.outcome == VirtualizationMethodOutcome.SUPPORT }
}

internal fun HelperProcessSnapshot.matchesApp(identity: UidIdentityProbeResult): Boolean =
    available && namespaceSourceValid && profile == HelperProcessProfile.REGULAR &&
        identity.uid > 0 && identity.uid == identity.applicationUid && identity.uid == uid &&
        identity.packageName.isNotBlank() && identity.packageName == packageName

internal fun compareNamespaces(
    main: VirtualizationProcessInfo,
    identity: UidIdentityProbeResult,
    native: VirtualizationNativeSnapshot,
    peer: HelperProcessSnapshot,
): NamespaceComparison {
    val depth = pidDepth(main.processStatus)
    val paired = peer.matchesApp(identity)
    val rows = mutableListOf<VirtualizationMethodResult>()
    val signals = mutableListOf<VirtualizationSignal>()
    fun compare(kind: String, local: String, other: String, pid: Boolean) {
        fun valid(link: String): Boolean {
            val inode = link.removePrefix("$kind:[").removeSuffix("]").toUIntOrNull() ?: return false
            return inode > 0u && link == "$kind:[$inode]"
        }
        val comparable = paired && (pid || (native.available && peer.nativeAvailable)) && valid(local) && valid(other)
        val differs = comparable && local != other
        val title = if (pid) "PID namespace" else "Same-UID mount namespace"
        val titleCopy = message(
            if (pid) VirtualizationCopyId.METHOD_PID_NAMESPACE else VirtualizationCopyId.METHOD_MOUNT_NAMESPACE,
        )
        val detail = buildString {
            append("Regular helper same UID and package=$paired. ")
            append("Main=${local.ifBlank { "unavailable" }}, helper=${other.ifBlank { "unavailable" }}. ")
            if (pid) append("Visible PID levels=${depth ?: "unavailable"}. CONFIG_PID_NS may be disabled. " +
                "A single level cannot exclude nesting outside this procfs view.")
            else append("Zygote can unshare mounts per app process. Compare mount contents separately.")
        }
        val summary = when {
            !comparable && pid && local == "errno=2" && other == "errno=2" && depth == null && paired ->
                "PID namespace interface absent"
            !comparable -> "Pair unavailable"
            differs -> "Different namespaces"
            else -> "Same namespace"
        }
        val summaryCopy = message(
            when {
                !comparable && pid && local == "errno=2" && other == "errno=2" && depth == null && paired ->
                    VirtualizationCopyId.NAMESPACE_SUMMARY_PID_INTERFACE_ABSENT
                !comparable -> VirtualizationCopyId.NAMESPACE_SUMMARY_PAIR_UNAVAILABLE
                differs -> VirtualizationCopyId.NAMESPACE_SUMMARY_DIFFERENT
                else -> VirtualizationCopyId.NAMESPACE_SUMMARY_SAME
            },
        )
        val pairedArg = textArg(message(if (paired) VirtualizationCopyId.VALUE_YES else VirtualizationCopyId.VALUE_NO))
        val localArg = if (local.isBlank()) {
            textArg(message(VirtualizationCopyId.VALUE_UNAVAILABLE))
        } else {
            rawArg(local)
        }
        val otherArg = if (other.isBlank()) {
            textArg(message(VirtualizationCopyId.VALUE_UNAVAILABLE))
        } else {
            rawArg(other)
        }
        val detailCopy = if (pid) {
            message(
                if (paired) VirtualizationCopyId.NAMESPACE_PID_DETAIL_PAIRED else VirtualizationCopyId.NAMESPACE_PID_DETAIL_UNPAIRED,
                pairedArg,
                localArg,
                otherArg,
                if (depth == null) textArg(message(VirtualizationCopyId.VALUE_UNAVAILABLE)) else countArg(depth),
            )
        } else {
            message(
                if (paired) VirtualizationCopyId.NAMESPACE_MOUNT_DETAIL_PAIRED else VirtualizationCopyId.NAMESPACE_MOUNT_DETAIL_UNPAIRED,
                pairedArg,
                localArg,
                otherArg,
            )
        }
        val outcome = when {
            differs && pid -> VirtualizationMethodOutcome.WARNING
            !comparable || (pid && depth == null) -> VirtualizationMethodOutcome.SUPPORT
            else -> VirtualizationMethodOutcome.INFO
        }
        rows += VirtualizationMethodResult(
            title,
            summary,
            outcome,
            detail,
            labelCopy = titleCopy,
            summaryCopy = summaryCopy,
            detailCopy = detailCopy,
        )
        if (pid && (differs || (depth ?: 0) > 1)) {
            signals += VirtualizationSignal("virt_pid_namespace", title,
                if (differs) summary else "Multiple visible levels", VirtualizationSignalGroup.CONSISTENCY,
                if (differs) VirtualizationSignalSeverity.WARNING else VirtualizationSignalSeverity.INFO, detail,
                labelCopy = titleCopy,
                valueCopy = if (differs) {
                    summaryCopy
                } else {
                    message(VirtualizationCopyId.NAMESPACE_SIGNAL_MULTIPLE_PID_LEVELS)
                },
                detailCopy = detailCopy,
            )
        }
    }
    compare("pid", main.pidNamespace, peer.pidNamespace, true)
    compare("mnt", native.mountNamespaceInode, peer.mountNamespaceInode, false)
    return NamespaceComparison(rows, signals)
}
