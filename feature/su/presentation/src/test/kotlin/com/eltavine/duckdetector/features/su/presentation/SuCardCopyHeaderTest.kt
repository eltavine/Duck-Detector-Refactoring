package com.eltavine.duckdetector.features.su.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.su.domain.SuStage
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import com.eltavine.duckdetector.features.su.presentation.model.SuHeaderFact as Fact
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SuCardCopyHeaderTest {

    @Test
    fun `loading header facts are keyed placeholders with support status`() {
        val copy = suCopy(stage = SuStage.LOADING)

        assertEquals(listOf(Fact.ARTIFACTS, Fact.DAEMONS, Fact.CONTEXT, Fact.PROCESSES), copy.headerFacts.map { it.fact })
        copy.headerFacts.forEach { fact ->
            assertEquals(UiText.Message(factKey(fact.fact)), fact.label)
            assertEquals(UiText.Message(SuCopyKey.VALUE_PENDING), fact.value)
            assertEquals(DetectorStatus.info(InfoKind.SUPPORT), fact.status)
        }
    }

    @Test
    fun `failed header marks probe facts as errors and processes not available`() {
        val copy = suCopy(stage = SuStage.FAILED, errorMessage = "native probe died")

        assertEquals(UiText.Message(SuCopyKey.VALUE_ERROR), copy.fact(Fact.ARTIFACTS).value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_ERROR), copy.fact(Fact.DAEMONS).value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_ERROR), copy.fact(Fact.CONTEXT).value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_NOT_AVAILABLE), copy.fact(Fact.PROCESSES).value)
        assertEquals(DetectorStatus.info(InfoKind.ERROR), copy.fact(Fact.ARTIFACTS).status)
        assertEquals(DetectorStatus.info(InfoKind.ERROR), copy.fact(Fact.DAEMONS).status)
        assertEquals(DetectorStatus.info(InfoKind.ERROR), copy.fact(Fact.CONTEXT).status)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), copy.fact(Fact.PROCESSES).status)
    }

    @Test
    fun `ready clean header reports none zero and normal without raw status strings`() {
        val copy = suCopy(suBinaries = emptyList(), daemons = emptyList(), suspiciousProcesses = emptyList())

        assertEquals(UiText.Message(SuCopyKey.VALUE_NONE), copy.fact(Fact.ARTIFACTS).value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_NONE), copy.fact(Fact.DAEMONS).value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_NORMAL), copy.fact(Fact.CONTEXT).value)
        assertEquals(UiText.Literal("0"), copy.fact(Fact.PROCESSES).value)
        assertEquals(DetectorStatus.allClear(), copy.fact(Fact.ARTIFACTS).status)
        assertEquals(DetectorStatus.allClear(), copy.fact(Fact.DAEMONS).status)
        assertEquals(DetectorStatus.allClear(), copy.fact(Fact.CONTEXT).status)
        assertEquals(DetectorStatus.allClear(), copy.fact(Fact.PROCESSES).status)
    }

    @Test
    fun `header processes fact counts suspicious processes not checked contexts`() {
        val cleanWithManyChecked = suCopy(checkedProcessCount = 42, suspiciousProcesses = emptyList())
        assertEquals(UiText.Literal("0"), cleanWithManyChecked.fact(Fact.PROCESSES).value)
        assertEquals(DetectorStatus.allClear(), cleanWithManyChecked.fact(Fact.PROCESSES).status)

        val suspiciousWithZeroChecked = suCopy(
            checkedProcessCount = 0,
            suspiciousProcesses = listOf("u:r:magisk:s0", "u:r:su:s0", "u:r:daemon:s0"),
        )
        assertEquals(UiText.Literal("3"), suspiciousWithZeroChecked.fact(Fact.PROCESSES).value)
        assertEquals(DetectorStatus.danger(), suspiciousWithZeroChecked.fact(Fact.PROCESSES).status)

        val fallback = suCopy(nativeAvailable = false, checkedProcessCount = 42, suspiciousProcesses = listOf("u:r:su:s0"))
        assertEquals(UiText.Message(SuCopyKey.VALUE_NOT_AVAILABLE), fallback.fact(Fact.PROCESSES).value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), fallback.fact(Fact.PROCESSES).status)
    }

    @Test
    fun `ready positive header reports counts names and abnormal context`() {
        val copy = suCopy(
            suBinaries = listOf("/system/bin/su", "/system/xbin/su"),
            daemons = listOf(suDaemon("magiskd"), suDaemon("kernelsu")),
            selfContextAbnormal = true,
        )

        assertEquals(UiText.Literal("2"), copy.fact(Fact.ARTIFACTS).value)
        assertEquals(DetectorStatus.danger(), copy.fact(Fact.ARTIFACTS).status)
        assertEquals(UiText.Literal("magiskd/kernelsu"), copy.fact(Fact.DAEMONS).value)
        assertEquals(DetectorStatus.danger(), copy.fact(Fact.DAEMONS).status)
        assertEquals(UiText.Message(SuCopyKey.VALUE_ABNORMAL), copy.fact(Fact.CONTEXT).value)
        assertEquals(DetectorStatus.danger(), copy.fact(Fact.CONTEXT).status)
    }

    @Test
    fun `header daemon overflow uses nested typed count`() {
        val overflow = UiText.Message(
            SuCopyKey.DAEMON_NAMES_OVERFLOW,
            listOf(TextArg.Literal("magiskd/kernelsu"), TextArg.Count(2)),
        )
        val copy = suCopy(
            daemons = listOf(
                suDaemon("magiskd"),
                suDaemon("kernelsu"),
                suDaemon("apatch"),
                suDaemon("susfs"),
            ),
        )

        assertEquals(overflow, copy.fact(Fact.DAEMONS).value)
        assertTrue(copy.fact(Fact.DAEMONS).value is UiText.Message)
    }

    @Test
    fun `unknown self context is support status while blank app label stays distinct`() {
        val unknown = suCopy(selfContext = "", selfContextAbnormal = false)
        assertEquals(UiText.Message(SuCopyKey.VALUE_UNKNOWN), unknown.fact(Fact.CONTEXT).value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), unknown.fact(Fact.CONTEXT).status)

        val abnormalWithoutContext = suCopy(selfContext = "", selfContextAbnormal = true)
        assertEquals(UiText.Message(SuCopyKey.VALUE_ABNORMAL), abnormalWithoutContext.fact(Fact.CONTEXT).value)
        assertEquals(DetectorStatus.danger(), abnormalWithoutContext.fact(Fact.CONTEXT).status)
    }

    @Test
    fun `loading impact has one support item`() {
        val items = suCopy(stage = SuStage.LOADING).impactItems

        assertEquals(1, items.size)
        assertEquals(UiText.Message(SuCopyKey.IMPACT_GATHERING), items.single().text)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), items.single().status)
    }

    @Test
    fun `failed impact preserves raw error as literal or uses keyed fallback`() {
        val raw = "probe failed: /proc/1234/attr/current (SELinux)"
        val withError = suCopy(stage = SuStage.FAILED, errorMessage = raw).impactItems

        assertEquals(1, withError.size)
        assertEquals(UiText.Literal(raw), withError.single().text)
        assertEquals(DetectorStatus.info(InfoKind.ERROR), withError.single().status)

        val withoutError = suCopy(stage = SuStage.FAILED, errorMessage = null).impactItems
        assertEquals(UiText.Message(SuCopyKey.IMPACT_SCAN_FAILED), withoutError.single().text)
        assertEquals(DetectorStatus.info(InfoKind.ERROR), withoutError.single().status)
    }

    @Test
    fun `any root indicator selects the danger impact trio`() {
        val reports = listOf(
            suCopy(daemons = listOf(suDaemon("magiskd"))),
            suCopy(suBinaries = listOf("/system/bin/su")),
            suCopy(selfContextAbnormal = true),
            suCopy(suspiciousProcesses = listOf("u:r:su:s0")),
            suCopy(suBinaries = listOf("/system/bin/su"), nativeAvailable = false),
        )

        reports.forEach { copy ->
            assertEquals(
                listOf(
                    SuCopyKey.IMPACT_PRIVILEGE_TOOLS,
                    SuCopyKey.IMPACT_ROOT_MANAGER,
                    SuCopyKey.IMPACT_SENSITIVE_APPS,
                ),
                copy.impactItems.map { copyKeyOf(it.text) },
            )
            copy.impactItems.forEach { item ->
                assertTrue(item.text is UiText.Message)
                assertEquals(DetectorStatus.danger(), item.status)
            }
        }
    }

    @Test
    fun `clean native impact states the limits of heuristic evidence`() {
        val items = suCopy().impactItems

        assertEquals(
            listOf(
                SuCopyKey.IMPACT_NO_COMMON_ARTIFACTS,
                SuCopyKey.IMPACT_CONTEXT_NORMAL,
                SuCopyKey.IMPACT_HEURISTIC_NOT_PROOF,
            ),
            items.map { copyKeyOf(it.text) },
        )
        assertEquals(
            listOf(
                DetectorStatus.allClear(),
                DetectorStatus.allClear(),
                DetectorStatus.info(InfoKind.SUPPORT),
            ),
            items.map { it.status },
        )
        items.forEach { assertTrue(it.text is UiText.Message) }
    }

    @Test
    fun `clean fallback impact keeps unavailable process coverage visible`() {
        val items = suCopy(nativeAvailable = false, selfContext = "").impactItems

        assertEquals(
            listOf(
                SuCopyKey.IMPACT_FILE_ADB_CLEAN,
                SuCopyKey.IMPACT_PROC_UNAVAILABLE,
                SuCopyKey.IMPACT_ABSENCE_NOT_PROOF,
            ),
            items.map { copyKeyOf(it.text) },
        )
        assertEquals(
            listOf(
                DetectorStatus.allClear(),
                DetectorStatus.info(InfoKind.SUPPORT),
                DetectorStatus.info(InfoKind.SUPPORT),
            ),
            items.map { it.status },
        )
        items.forEach { assertTrue(it.text is UiText.Message) }
    }

    private fun factKey(fact: Fact): SuCopyKey = when (fact) {
        Fact.ARTIFACTS -> SuCopyKey.FACT_ARTIFACTS
        Fact.DAEMONS -> SuCopyKey.FACT_DAEMONS
        Fact.CONTEXT -> SuCopyKey.FACT_CONTEXT
        Fact.PROCESSES -> SuCopyKey.FACT_PROCESSES
    }
}
