// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.selinux.data.probes

import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.data.text.argRaw
import com.eltavine.duckdetector.features.selinux.data.text.uiMsg
import com.eltavine.duckdetector.features.selinux.data.text.uiRaw
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey as K

import com.eltavine.duckdetector.capability.selinuxpolicy.data.selinuxSocketContextTargets
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle

/** ACK selinux_inode_setxattr converts the target after RELABELFROM and before RELABELTO. */
internal object SocketContextProbe {
    private val identity = Regex("socket_context_pid=([0-9]+) uid=([0-9]+) carrier=(u:r:app_zygote:s0(?::c[0-9]+(?:,c[0-9]+)*)?) enforcing=1")
    private val record = Regex("socket_case=(\\w+) round=([0-9]+) setup_errno=([0-9]+) result=(-?[0-9]+) errno=([0-9]+)")
    private val targets = selinuxSocketContextTargets()
    private val controls = mapOf("pre_malformed" to 22, "pre_absent" to 22, "pre_stock" to 13,
        "post_malformed" to 22, "post_absent" to 22, "post_stock" to 13)
    private val cases = controls.keys + targets.keys
    private data class Trial(val setup: Int, val result: Int, val error: Int)

    private fun result(
        status: String,
        statusCopy: SelinuxText,
        details: String,
        detailCopy: List<SelinuxText>,
        detections: List<String> = emptyList(),
        denied: Boolean = false,
    ) =
        SelinuxCheckResult(method = SelinuxOracle.SOCKET_CONTEXT.label, oracle = SelinuxOracle.SOCKET_CONTEXT,
            status = status, statusCopy = statusCopy, isSecure = if (detections.isNotEmpty()) false else null,
            permissionDenied = denied, details = details, detailCopy = detailCopy, socketContextDetections = detections)

    fun interpret(raw: String?): SelinuxCheckResult {
        if (raw.isNullOrBlank()) return result("Unavailable", uiMsg(K.STATUS_UNAVAILABLE),
            "No App Zygote socket-context observations.", listOf(uiMsg(K.DETAIL_SOCKET_NO_OBSERVATIONS)))
        if (raw.length > 16000) return result("Inconclusive", uiMsg(K.STATUS_INCONCLUSIVE),
            "Oversized socket-context report.", listOf(uiMsg(K.DETAIL_SOCKET_OVERSIZED)))
        val lines = raw.lineSequence().filter { it.isNotBlank() }.toList()
        fun info(status: String, reason: String, reasonKey: com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey? = null,
            arg: String? = null, denied: Boolean = false): SelinuxCheckResult {
            val statusKey = when (status) {
                "Unavailable" -> K.STATUS_UNAVAILABLE
                "Inconclusive" -> K.STATUS_INCONCLUSIVE
                "Permission limited" -> K.STATUS_PERMISSION_LIMITED
                "Unsupported" -> K.STATUS_UNSUPPORTED
                "Privileged context recognized" -> K.STATUS_SOCKET_PRIVILEGED_RECOGNIZED
                else -> K.STATUS_SOCKET_TESTED_NOT_RECOGNIZED
            }
            val reasonCopy = when (reasonKey) {
                null -> uiRaw(reason)
                else -> if (arg == null) uiMsg(reasonKey) else uiMsg(reasonKey, argRaw(arg))
            }
            return result(status, uiMsg(statusKey), "$reason\n$raw", listOf(reasonCopy, uiRaw(raw)), denied = denied)
        }
        if (lines.count { it == "socket_context_schema=1" } != 1)
            return info("Inconclusive", "Unknown or duplicated socket-context schema.", K.DETAIL_SOCKET_UNKNOWN_SCHEMA)
        val carrier = lines.singleOrNull { it.startsWith("socket_context_pid=") }?.let(identity::matchEntire)
            ?: return info("Unavailable", "App Zygote/enforcing identity gate did not pass.", K.DETAIL_SOCKET_IDENTITY_GATE)
        if (carrier.groupValues[1].toIntOrNull()?.let { it > 0 } != true ||
            carrier.groupValues[2].toIntOrNull()?.let { it >= 10000 } != true)
            return info("Unavailable", "Invalid carrier PID or application UID.", K.DETAIL_SOCKET_INVALID_IDENTITY)
        val samples = mutableMapOf<Pair<Int, String>, Trial>()
        for (line in lines.filter { it.startsWith("socket_case=") }) {
            val groups = record.matchEntire(line)?.groupValues
                ?: return info("Inconclusive", "Malformed socket-context record.", K.DETAIL_SOCKET_MALFORMED)
            val round = groups[2].toIntOrNull()
            val values = (3..5).map { groups[it].toIntOrNull() }
            if (groups[1] !in cases || round == null || round !in 0..2 || values.any { it == null })
                return info("Inconclusive", "Unknown case, round or numeric overflow.", K.DETAIL_SOCKET_UNKNOWN_CASE)
            val trial = Trial(values[0]!!, values[1]!!, values[2]!!)
            if (samples.put(round to groups[1], trial) != null)
                return info("Inconclusive", "Duplicated socket-context record.", K.DETAIL_SOCKET_DUPLICATE)
        }
        if (samples.values.any { it.setup in setOf(1, 13) })
            return info("Permission limited", "Socket setup denied; no context conclusion.", K.DETAIL_SOCKET_SETUP_DENIED, denied = true)
        if (samples.values.any { it.setup in setOf(38, 93, 95, 97) || it.error in setOf(38, 93, 95, 97) })
            return info("Unsupported", "NETLINK_SELINUX socket or xattr is unavailable.", K.DETAIL_SOCKET_UNAVAILABLE)
        if (samples.values.any { it.setup != 0 || it.result != -1 } ||
            lines.count { it == "socket_context_complete=1 identity_unchanged=1" } != 1 ||
            samples.size != 3 * cases.size || lines.size != 3 + samples.size
        ) return info("Inconclusive", "Incomplete collection, changed identity, unexpected success or extra records.", K.DETAIL_SOCKET_INCOMPLETE)
        for (round in 0..2) for ((name, errno) in controls) {
            if (samples[round to name]?.error != errno) {
                val limited = name.endsWith("malformed") && samples[round to name]?.error in setOf(1, 13)
                return info(if (limited) "Permission limited" else "Inconclusive",
                    "Malformed, absent-type or stock controls failed; no context conclusion.", K.DETAIL_SOCKET_CONTROLS_FAILED, denied = limited)
            }
        }
        val hits = mutableListOf<String>()
        for ((name, context) in targets) {
            val errors = (0..2).map { samples.getValue(it to name).error }.toSet()
            when (errors) {
                setOf(13) -> hits += context
                setOf(22) -> Unit
                else -> return info("Inconclusive", "Unstable or unclassified target refusal: $name.", K.DETAIL_SOCKET_UNSTABLE_REFUSAL, arg = name)
            }
        }
        return if (hits.isNotEmpty()) result("Privileged context recognized", uiMsg(K.STATUS_SOCKET_PRIVILEGED_RECOGNIZED),
            "NETLINK_SELINUX socket relabels recognized ${hits.joinToString()}. " +
                "Three rounds matched EINVAL malformed/absent controls and an EACCES stock control before and after. " +
                "This supports non-stock SELinux policy, not active root privilege. " +
                "It is correlated with other context-validity probes. Updated KernelSU hiding can suppress it.\n$raw",
            listOf(
                uiMsg(K.DETAIL_SOCKET_RECOGNIZED_PREFIX, argRaw(hits.joinToString())),
                uiMsg(K.DETAIL_SOCKET_RECOGNIZED_CONTROLS),
                uiMsg(K.DETAIL_SOCKET_RECOGNIZED_LIMIT),
                uiMsg(K.DETAIL_SOCKET_RECOGNIZED_CORRELATION),
                uiRaw(raw),
            ), detections = hits)
        else info("Tested contexts not recognized", "Controls passed; tested labels returned EINVAL. Hidden policy is not excluded.", K.DETAIL_SOCKET_NOT_RECOGNIZED)
    }
}
