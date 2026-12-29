package com.eltavine.duckdetector.features.tee.data.verification.rkp

import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class RkpProvisioningInfoCopyTest {
    private val parser = RkpProvisioningInfoParser()

    private fun messages(text: TeeText): List<DomainCopyText.Message<TeeCopyKey>> = buildList {
        fun visit(node: TeeText) {
            if (node !is DomainCopyText.Message<TeeCopyKey>) return
            add(node)
            node.args.forEach { arg -> if (arg is DomainCopyArg.Nested) visit(arg.text as TeeText) }
        }
        visit(text)
    }

    private fun keys(result: RkpProvisioningInfo): List<Any> =
        messages(result.issueCopy!!).map { it.key }

    private fun parseCbor(value: String): RkpProvisioningInfo = parser.parse(derCbor(value))

    @Test
    fun `decoding failures map oversized and malformed extensions to typed keys`() {
        val oversized = parser.parse(ByteArray(65537))
        assertEquals(DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_RKP_PARSE_TOO_LARGE), oversized.issueCopy)
        val malformed = parser.parse(hex("0402a0"))
        assertEquals(TeeValueCopyKey.VAL_RKP_PARSE_NOT_DER_CBOR, (malformed.issueCopy as? DomainCopyText.Message<TeeCopyKey>)?.key)
        assertEquals("Provisioning info could not be decoded as a DER-wrapped CBOR map.", malformed.issue)
        val notDer = parser.parse(hex("3000"))
        assertEquals(TeeValueCopyKey.VAL_RKP_PARSE_NOT_DER_CBOR, (notDer.issueCopy as? DomainCopyText.Message<TeeCopyKey>)?.key)
        // A valid DER wrapper around a non-map payload also maps to the structural decode failure.
        val notMap = parser.parse(hex("040101"))
        assertEquals(TeeValueCopyKey.VAL_RKP_PARSE_NOT_DER_CBOR, (notMap.issueCopy as? DomainCopyText.Message<TeeCopyKey>)?.key)
        assertEquals("Provisioning info could not be decoded as a DER-wrapped CBOR map.", notDer.issue)
    }

    @Test
    fun `missing keys join typed messages in parser order`() {
        val result = parseCbor("a0")
        assertEquals(
            listOf(
                TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
                TeeValueCopyKey.VAL_RKP_PARSE_KEY1_ABSENT,
                TeeValueCopyKey.VAL_RKP_PARSE_KEY4_ABSENT,
            ),
            keys(result),
        )
        assertEquals("Required provisioning key 1 was absent. Required provisioning key 4 was absent.", result.issue)
    }

    @Test
    fun `wrong field types carry the raw key identifier as an argument`() {
        val badCount = parseCbor("a3 01 f5 03 00 04 63 544545")
        assertEquals(
            listOf(
                TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
                TeeValueCopyKey.VAL_RKP_PARSE_KEY1_COUNT,
                TeeValueCopyKey.VAL_RKP_PARSE_KEY_NOT_TEXT,
            ),
            keys(badCount),
        )
        assertEquals(
            listOf(DomainCopyArg.Literal("3")),
            messages(badCount.issueCopy!!).single { it.key == TeeValueCopyKey.VAL_RKP_PARSE_KEY_NOT_TEXT }.args,
        )
        assertNull(badCount.manufacturer)
        assertEquals("TEE", badCount.validatedEntity)
    }

    @Test
    fun `nested and truncated metadata report explicit typed bounds`() {
        val nested = parseCbor("a3 01 00 04 63 544545 05 " + "81".repeat(40) + "00")
        assertEquals(
            listOf(TeeValueCopyKey.VAL_RKP_PARSE_KEY5_DEPTH),
            keys(nested),
        )
        assertEquals(
            listOf(DomainCopyArg.Literal("32")),
            messages(nested.issueCopy!!).single().args,
        )
        assertNull(nested.buildMetadata)

        val long = parseCbor("a3 01 00 04 63 544545 05 79 2328 " + "61".repeat(9000))
        assertEquals(
            listOf(TeeValueCopyKey.VAL_RKP_PARSE_KEY5_TRUNCATED),
            keys(long),
        )
        assertEquals(
            listOf(DomainCopyArg.Literal("8192")),
            messages(long.issueCopy!!).single().args,
        )
    }

    @Test
    fun `valid provisioning info keeps no issue or issue copy`() {
        val result = parseCbor("a2 01 01 04 63 544545")
        assertEquals(1, result.certsIssued)
        assertEquals("TEE", result.validatedEntity)
        assertNull(result.issue)
        assertNull(result.issueCopy)
    }

    @Test
    fun `raw evidence values in the canonical issue survive unchanged beside typed copy`() {
        val result = parseCbor("a3 01 f5 03 00 04 63 544545")
        assertEquals(
            "Provisioning key 1 was not a non-negative supported certificate count. " +
                "Provisioning key 3 was not a text string.",
            result.issue,
        )
    }
}

private fun hex(value: String): ByteArray = value.filterNot(Char::isWhitespace)
    .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
