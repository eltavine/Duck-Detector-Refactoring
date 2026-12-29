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

package com.eltavine.duckdetector.features.selinux.data.probes

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.features.selinux.data.native.SelinuxNativeAuditBridge
import com.eltavine.duckdetector.features.selinux.data.native.SelinuxNativeAuditSnapshot
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxTextArg
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SelinuxAuditRuntimeCopyTest {

    private fun SelinuxText?.key(): SelinuxCopyKey = when (val text = this) {
        is DomainCopyText.Message<SelinuxCopyKey> -> text.key
        is DomainCopyText.Plural<SelinuxCopyKey> -> text.key
        is DomainCopyText.Literal -> error("expected keyed text, got literal: ${text.value}")
        is DomainCopyText.Join -> error("SELinux audit copy does not produce joined descriptors")
        null -> error("expected keyed text, got null")
    }

    @Test
    fun `runtime probe evidence keeps raw fields and attaches typed labels and values`() {
        val output = listOf(
            "03-19 12:00:00.000  1  1 W auditd : zn-auditpatch marker",
            "03-19 12:00:00.000  1  1 I logd : logd PLT hook success",
            """03-19 12:00:00.000  1  1 W auditd : type=1400 audit(0.0:123): avc: denied { write } for tcontext=u:r:priv_app:s0:c512,c768 tclass=file""",
        ).joinToString("\n")
        val hits = SelinuxAuditRuntimeProbe().buildRuntimeHits(
            output = output,
            probeMarker = null,
            referenceSignatures = emptyList(),
            allowObserved = true,
        )
        assertEquals(4, hits.size)

        val allow = hits[0]
        assertEquals("Unexpected allow", allow.label)
        assertEquals("selinux_check_access", allow.value)
        assertEquals("Controlled deny probes returned allow for the current app context.", allow.detail)
        assertTrue(allow.strongSignal)
        assertEquals(SelinuxRowsCopyKey.AUDIT_EVIDENCE_UNEXPECTED_ALLOW, allow.labelCopy.key())
        assertNull(allow.valueCopy)
        assertEquals(SelinuxRowsCopyKey.AUDIT_EVIDENCE_UNEXPECTED_ALLOW_DETAIL, allow.detailCopy.key())

        val logTag = hits[1]
        assertEquals("Log tag", logTag.label)
        assertEquals("zn-auditpatch", logTag.value)
        assertEquals("03-19 12:00:00.000 1 1 W auditd : zn-auditpatch marker", logTag.detail)
        assertTrue(logTag.strongSignal)
        assertEquals(SelinuxRowsCopyKey.AUDIT_EVIDENCE_LOG_TAG, logTag.labelCopy.key())
        assertNull(logTag.valueCopy)
        assertNull(logTag.detailCopy)

        val fakeContext = hits[2]
        assertEquals("Fake tcontext", fakeContext.label)
        assertEquals("priv_app alias", fakeContext.value)
        assertTrue(fakeContext.detail!!.startsWith("03-19 12:00:00.000"))
        assertTrue(fakeContext.strongSignal)
        assertEquals(SelinuxRowsCopyKey.AUDIT_EVIDENCE_FAKE_TCONTEXT, fakeContext.labelCopy.key())
        assertEquals(SelinuxRowsCopyKey.AUDIT_EVIDENCE_PRIV_APP_ALIAS, fakeContext.valueCopy.key())
        assertNull(fakeContext.detailCopy)

        val hook = hits[3]
        assertEquals("Native hook", hook.label)
        assertEquals("libauditpatch.so", hook.value)
        assertEquals("03-19 12:00:00.000 1 1 I logd : logd PLT hook success", hook.detail)
        assertTrue(hook.strongSignal)
        assertEquals(SelinuxRowsCopyKey.AUDIT_EVIDENCE_NATIVE_HOOK, hook.labelCopy.key())
        assertNull(hook.valueCopy)
        assertNull(hook.detailCopy)
    }

    @Test
    fun `correlated context mismatch keeps raw comparison and expects original tcontext`() {
        val marker = "ddprobe_runtime_1"
        val reference = AuditAvcSignature(
            permission = "write",
            scontext = "u:r:untrusted_app:s0:c1,c2",
            tcontext = "u:object_r:system_file:s0",
            tclass = "file",
        )
        val line = """type=1400 audit(0.0:123): avc: denied { write } for scontext=u:r:untrusted_app:s0:c1,c2 tcontext=u:r:shell:s0 tclass=file permissive=0 duckdetector_probe=$marker"""
        val hits = SelinuxAuditRuntimeProbe().buildRuntimeHits(
            output = line,
            probeMarker = marker,
            referenceSignatures = listOf(reference),
            allowObserved = false,
        )
        val hit = hits.single()
        assertEquals("Tcontext mismatch", hit.label)
        assertEquals("expected u:object_r:system_file:s0", hit.value)
        assertEquals(line, hit.detail)
        assertTrue(hit.strongSignal)
        assertEquals(SelinuxRowsCopyKey.AUDIT_EVIDENCE_TCONTEXT_MISMATCH, hit.labelCopy.key())
        assertEquals(
            DomainCopyText.Message<SelinuxCopyKey>(
                SelinuxRowsCopyKey.AUDIT_EVIDENCE_EXPECTED_TCONTEXT,
                listOf(DomainCopyArg.Literal("u:object_r:system_file:s0")),
            ),
            hit.valueCopy,
        )
        assertNull(hit.detailCopy)
    }

    @Test
    fun `side-channel and suspicious-actor evidence carry typed labels while values stay raw`() {
        val line = """type=1400 audit(0.0:123): avc: denied { open } for comm="su" path="/proc/1/mem" scontext=u:r:untrusted_app:s0:c1,c2 tcontext=u:r:init:s0 tclass=file permissive=0"""
        val probe = AuditAvcSideChannelProbe()
        val leak = probe.evaluate(line).hits.single()
        assertEquals("AVC denial leak", leak.label)
        assertEquals("comm=su", leak.value)
        assertEquals(line, leak.detail)
        assertEquals(false, leak.strongSignal)
        assertEquals(SelinuxRowsCopyKey.AUDIT_EVIDENCE_AVC_DENIAL_LEAK, leak.labelCopy.key())
        assertNull(leak.valueCopy)
        assertNull(leak.detailCopy)

        val actor = probe.evaluateSuspiciousActors(line).hits.single()
        assertEquals("su-related AVC", actor.label)
        assertEquals("comm=su", actor.value)
        assertEquals(line, actor.detail)
        assertEquals(false, actor.strongSignal)
        assertEquals(SelinuxRowsCopyKey.AUDIT_EVIDENCE_SU_RELATED_AVC, actor.labelCopy.key())
        assertNull(actor.valueCopy)
        assertNull(actor.detailCopy)
    }

    @Test
    fun `direct probe fallback nests typed logcat failure and preserves canonical sentence`() {
        val native = FakeBridge(
            SelinuxNativeAuditSnapshot(available = true, callbackInstalled = true, probeRan = true),
        )
        val logcat = FakeReader(
            SelinuxAuditLogcatReadResult(
                checked = false,
                output = "",
                failureReason = "Recent auditd event logs timed out.",
                failureReasonCopy = timedOutAuditLogcatRead().failureReasonCopy,
            ),
        )
        val result = SelinuxAuditRuntimeProbe(nativeBridge = native, logcatReader = logcat).inspect()
        assertEquals(
            "Recent auditd event logs timed out. Direct libselinux callback capture still worked in-process.",
            result.failureReason,
        )
        assertEquals(
            DomainCopyText.Message<SelinuxCopyKey>(
                SelinuxRowsCopyKey.AUDIT_FAILURE_DIRECT_PROBE_STILL_WORKED,
                listOf(DomainCopyArg.Nested(DomainCopyText.Message<SelinuxCopyKey>(SelinuxRowsCopyKey.AUDIT_LOGCAT_TIMEOUT))),
            ),
            result.failureReasonCopy,
        )
    }

    @Test
    fun `direct probe fallback uses raw argument when logcat failure has no typed copy`() {
        val native = FakeBridge(SelinuxNativeAuditSnapshot(callbackInstalled = true, probeRan = true))
        val logcat = FakeReader(
            SelinuxAuditLogcatReadResult(checked = false, output = "", failureReason = "symbol lookup failed"),
        )
        val result = SelinuxAuditRuntimeProbe(nativeBridge = native, logcatReader = logcat).inspect()
        assertEquals(
            "symbol lookup failed Direct libselinux callback capture still worked in-process.",
            result.failureReason,
        )
        assertEquals(
            DomainCopyText.Message<SelinuxCopyKey>(
                SelinuxRowsCopyKey.AUDIT_FAILURE_DIRECT_PROBE_STILL_WORKED,
                listOf(DomainCopyArg.Literal("symbol lookup failed")),
            ),
            result.failureReasonCopy,
        )
    }

    @Test
    fun `native failure remains raw and takes precedence over typed logcat failure`() {
        val native = FakeBridge(SelinuxNativeAuditSnapshot(failureReason = "native snapshot failed: status=42"))
        val logcat = FakeReader(
            SelinuxAuditLogcatReadResult(
                checked = false,
                output = "",
                failureReason = "Recent auditd event logs timed out.",
                failureReasonCopy = timedOutAuditLogcatRead().failureReasonCopy,
            ),
        )
        val result = SelinuxAuditRuntimeProbe(nativeBridge = native, logcatReader = logcat).inspect()
        assertEquals("native snapshot failed: status=42", result.failureReason)
        assertNull(result.failureReasonCopy)
    }

    @Test
    fun `logcat failure factories classify fixed and transient failures without changing raw text`() {
        val timeout = timedOutAuditLogcatRead()
        assertEquals(false, timeout.checked)
        assertEquals("", timeout.output)
        assertEquals("Recent auditd event logs timed out.", timeout.failureReason)
        assertEquals(SelinuxRowsCopyKey.AUDIT_LOGCAT_TIMEOUT, timeout.failureReasonCopy.key())

        val unreadable = unreadableAuditLogcatRead("logcat output")
        assertEquals(false, unreadable.checked)
        assertEquals("logcat output", unreadable.output)
        assertEquals("Recent auditd event logs are not readable from the current app context.", unreadable.failureReason)
        assertEquals(SelinuxRowsCopyKey.AUDIT_LOGCAT_NOT_READABLE, unreadable.failureReasonCopy.key())

        val denied = failedAuditLogcatRead(RuntimeException("Permission denied"))
        assertEquals("Recent auditd event logs are not readable from the current app context.", denied.failureReason)
        assertEquals(SelinuxRowsCopyKey.AUDIT_LOGCAT_NOT_READABLE, denied.failureReasonCopy.key())

        val noMessage = failedAuditLogcatRead(RuntimeException())
        assertEquals("logcat probe failed", noMessage.failureReason)
        assertEquals(SelinuxRowsCopyKey.AUDIT_LOGCAT_FAILED, noMessage.failureReasonCopy.key())

        val raw = failedAuditLogcatRead(RuntimeException("logcat binary missing"))
        assertEquals("logcat binary missing", raw.failureReason)
        assertNull(raw.failureReasonCopy)
    }

    private class FakeBridge(
        private val snapshot: SelinuxNativeAuditSnapshot,
    ) : SelinuxNativeAuditBridge() {
        override fun collectSnapshot(): SelinuxNativeAuditSnapshot = snapshot
    }

    private class FakeReader(
        private val result: SelinuxAuditLogcatReadResult,
    ) : SelinuxAuditLogcatReader() {
        override fun readRecentAuditLogs(): SelinuxAuditLogcatReadResult = result
    }
}
