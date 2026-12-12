// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.selinux.data.probes

import com.eltavine.duckdetector.capability.selinuxpolicy.data.selinuxSocketContextTargets
import com.eltavine.duckdetector.features.selinux.domain.isRootSocketFinding
import org.junit.Assert.*
import org.junit.Test

class SocketContextProbeTest {
    private fun raw(ksu: Int = 13): String = buildString {
        appendLine("socket_context_schema=1")
        appendLine("socket_context_pid=123 uid=10123 carrier=u:r:app_zygote:s0:c512,c768 enforcing=1")
        repeat(3) { round ->
            val targets = selinuxSocketContextTargets().mapValues { (name, _) ->
                if (name == "ksu" || name == "ksu_file") ksu else 22
            }
            val cases = linkedMapOf("pre_malformed" to 22, "pre_absent" to 22, "pre_stock" to 13) +
                targets + linkedMapOf("post_malformed" to 22, "post_absent" to 22, "post_stock" to 13)
            for ((name, error) in cases) {
                appendLine("socket_case=$name round=$round setup_errno=0 result=-1 errno=$error")
            }
        }
        appendLine("socket_context_complete=1 identity_unchanged=1")
    }

    @Test fun `repeated recognition with controls is evidence`() {
        val result = SocketContextProbe.interpret(raw())
        assertEquals(false, result.isSecure)
        assertEquals(listOf("u:r:ksu:s0", "u:object_r:ksu_file:s0"), result.socketContextDetections)
        assertTrue(result.isRootSocketFinding())
        assertTrue(result.details.orEmpty().contains("u:r:ksu:s0"))
        assertTrue(result.details.orEmpty().contains("not active root privilege"))
    }

    @Test fun `other existing privileged labels use the same controlled path`() {
        for (name in listOf("magisk", "magisk_file", "kp", "adbroot", "zygisk_file")) {
            val sample = raw(22).lineSequence().joinToString("\n") { line ->
                if (line.startsWith("socket_case=$name ")) line.replace("errno=22", "errno=13") else line
            }
            val result = SocketContextProbe.interpret(sample)
            assertEquals(false, result.isSecure)
            val context = selinuxSocketContextTargets().getValue(name)
            assertEquals(listOf(context), result.socketContextDetections)
            assertEquals(name in setOf("magisk", "magisk_file", "kp"), result.isRootSocketFinding())
            assertTrue(result.details.orEmpty().contains(context))
        }
    }

    @Test fun `hidden or absent contexts remain informational`() {
        assertNull(SocketContextProbe.interpret(raw(22)).isSecure)
        assertEquals("Tested contexts not recognized", SocketContextProbe.interpret(raw(22)).status)
        assertEquals("Unavailable", SocketContextProbe.interpret(null).status)
    }

    @Test fun `uniform permission denial cannot establish recognition`() {
        val result = SocketContextProbe.interpret(raw().replace("errno=22", "errno=13"))
        assertNull(result.isSecure)
        assertTrue(result.permissionDenied)
        assertTrue(result.socketContextDetections.isEmpty())
        assertFalse(result.isRootSocketFinding())
    }

    @Test fun `incomplete duplicate and changing samples cannot establish recognition`() {
        val line = "socket_case=ksu round=1 setup_errno=0 result=-1 errno=13"
        for (sample in listOf(
            raw().replace("socket_context_complete=1 identity_unchanged=1", ""),
            raw() + line + "\n",
            raw().replace(line, line.replace("errno=13", "errno=22")),
            raw().replace("carrier=u:r:app_zygote:s0:c512,c768", "carrier=u:r:untrusted_app:s0"),
            raw().replace("uid=10123", "uid=0"),
            raw().replace(line, line.replace("result=-1 errno=13", "result=0 errno=0")),
            raw().replace("socket_context_schema=1", "socket_context_schema=2"),
            raw() + "unexpected=record\n",
        )) assertNull(SocketContextProbe.interpret(sample).isSecure)
    }

    @Test fun `failure before setxattr is distinct from its refusal`() {
        val result = SocketContextProbe.interpret(raw().replace(
            "socket_case=ksu round=1 setup_errno=0", "socket_case=ksu round=1 setup_errno=13"))
        assertEquals("Permission limited", result.status)
        assertNull(result.isSecure)
    }
}
