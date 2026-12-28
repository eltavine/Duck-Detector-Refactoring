package com.eltavine.duckdetector.features.bootloader.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyId
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingGroup
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingSeverity
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderMethodKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderMethodOutcome
import com.eltavine.duckdetector.features.bootloader.domain.bootloaderCopy
import com.eltavine.duckdetector.features.bootloader.domain.rawCopyArg
import com.eltavine.duckdetector.features.bootloader.domain.textCopyArg
import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey
import org.junit.Assert.assertEquals
import org.junit.Test

class BootloaderTypedCopyMapperTest {

    private val mapper = BootloaderCardCopyMapper()

    @Test
    fun `typed finding copies become localized messages without rewriting canonical evidence`() {
        val rawDetail = "Derived from ro.boot.verifiedbootstate.";
        val finding = finding(
            id = "lock_state",
            severity = BootloaderFindingSeverity.INFO,
            group = BootloaderFindingGroup.STATE,
            detail = rawDetail,
        ).copy(
            valueSpec = bootloaderCopy(BootloaderCopyId.VALUE_UNAVAILABLE),
            detailSpec = bootloaderCopy(
                BootloaderCopyId.DETAIL_LOCK_PROPERTIES,
                rawCopyArg("ro.boot.verifiedbootstate"),
            ),
        )

        val row = mapper.map(report(findings = listOf(finding))).stateRows.single()

        assertEquals(UiText.Message(BootloaderCopyKey.ROW_LOCK_STATE), row.label)
        assertEquals(UiText.Message(BootloaderCopyKey.VALUE_UNAVAILABLE), row.value)
        assertEquals(
            UiText.Message(
                BootloaderCopyKey.DETAIL_LOCK_PROPERTIES,
                listOf(TextArg.Literal("ro.boot.verifiedbootstate")),
            ),
            row.detail,
        )
        assertEquals("Evidence", finding.label)
        assertEquals("Observed", finding.value)
        assertEquals(rawDetail, finding.detail)
    }

    @Test
    fun `typed method detail renders nested messages and counts while raw detail stays available`() {
        val spec = bootloaderCopy(
            BootloaderCopyId.DETAIL_JOIN_LINE,
            textCopyArg(bootloaderCopy(BootloaderCopyId.DETAIL_PROPERTY_SOURCE, rawCopyArg("Reflection"))),
            textCopyArg(bootloaderCopy(BootloaderCopyId.DETAIL_PROPERTY_CROSS_CHECKED, rawCopyArg("2"))),
        )
        val method = method(
            kind = BootloaderMethodKind.KEY_ATTESTATION,
            outcome = BootloaderMethodOutcome.SUPPORT,
            detail = "canonical detail",
        ).copy(detailSpec = spec)

        val row = mapper.map(report(methods = listOf(method))).methodRows.single()

        assertEquals(
            UiText.Message(
                BootloaderCopyKey.DETAIL_JOIN_LINE,
                listOf(
                    TextArg.Nested(UiText.Message(BootloaderCopyKey.DETAIL_PROPERTY_SOURCE, listOf(TextArg.Literal("Reflection")))),
                    TextArg.Nested(UiText.Message(BootloaderCopyKey.DETAIL_PROPERTY_CROSS_CHECKED, listOf(TextArg.Literal("2")))),
                ),
            ),
            row.detail,
        )
        assertEquals("canonical detail", method.detail)
    }

    @Test
    fun `renderer maps count and trust root arguments to typed copy arguments`() {
        val rendered = renderBootloaderCopy(
            bootloaderCopy(
                BootloaderCopyId.DETAIL_PROPERTY_CROSS_CHECKED,
                rawCopyArg("3"),
            ),
        )
        assertEquals(
            UiText.Message(BootloaderCopyKey.DETAIL_PROPERTY_CROSS_CHECKED, listOf(TextArg.Literal("3"))),
            rendered,
        )
    }

    @Test
    fun `absent specs keep the canonical literal fallback`() {
        val row = mapper.map(
            report(
                findings = listOf(
                    finding(
                        id = "prop_custom",
                        severity = BootloaderFindingSeverity.INFO,
                        detail = "opaque producer detail",
                    ),
                ),
                methods = listOf(
                    method(
                        kind = BootloaderMethodKind.KEY_ATTESTATION,
                        outcome = BootloaderMethodOutcome.SUPPORT,
                        detail = "opaque method detail",
                    ),
                ),
            ),
        )

        assertEquals(UiText.Literal("opaque producer detail"), row.consistencyRows.single().detail)
        assertEquals(UiText.Literal("opaque method detail"), row.methodRows.single().detail)
    }
}
