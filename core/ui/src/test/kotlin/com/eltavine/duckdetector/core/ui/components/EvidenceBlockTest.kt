package com.eltavine.duckdetector.core.ui.components

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EvidenceBlockTest {

    @Test
    fun detectsPipeDelimitedAndEvidenceSourceLogs() {
        assertTrue(isRawEvidenceText("Evidence source=dedicated app_zygote carrier | Observed edge: a -> b"))
        assertTrue(isRawEvidenceText("Carrier=<unreadable> | Carrier state=failed"))
        assertTrue(isRawEvidenceText("key=val|key2=val2"))
        assertFalse(isRawEvidenceText("SELinux 处于强制执行模式，可见策略状态整体一致。"))
        assertFalse(isRawEvidenceText("single=value"))
        assertFalse(isRawEvidenceText("选项 A | 选项 B = 禁用"))
        assertFalse(isRawEvidenceText("foo | bar"))
        assertFalse(isRawEvidenceText("   "))
    }

    @Test
    fun splitsAndTrimsEvidenceLinesPreservingContent() {
        val raw = "Carrier=<unreadable> | Carrier state=failed |  Evidence source=dedicated app_zygote carrier  | "
        assertEquals(
            listOf(
                "Carrier=<unreadable>",
                "Carrier state=failed",
                "Evidence source=dedicated app_zygote carrier",
            ),
            splitEvidenceLines(raw),
        )
    }
}
