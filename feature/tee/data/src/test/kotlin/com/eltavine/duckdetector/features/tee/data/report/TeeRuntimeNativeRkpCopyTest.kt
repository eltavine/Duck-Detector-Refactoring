package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.capability.attestation.data.BootConsistencyResult
import com.eltavine.duckdetector.capability.helperprocess.data.IsolatedVbmetaRead
import com.eltavine.duckdetector.core.native.NativeCollectionOutcome
import com.eltavine.duckdetector.core.native.NativeCollectionStatus
import com.eltavine.duckdetector.features.tee.data.native.NativeTeeSnapshot
import com.eltavine.duckdetector.features.tee.data.verification.rkp.RkpProvisioningInfoParser
import com.eltavine.duckdetector.features.tee.data.verification.rkp.derCbor
import com.eltavine.duckdetector.features.tee.domain.TeeRkpState
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCheckValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeReportCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeRuntimeNativeRkpCopyTest {

    private val reducer = TeeReportReducer()

    private fun messages(text: TeeText): List<TeeText.Message> = buildList {
        fun visit(node: TeeText) {
            if (node !is TeeText.Message) return
            add(node)
            node.args.forEach { arg -> if (arg is TeeTextArg.Nested) visit(arg.text) }
        }
        visit(text)
    }

    private fun valueKeys(text: TeeText): List<TeeValueCopyKey> =
        messages(text).mapNotNull { it.key as? TeeValueCopyKey }

    private fun checkKeys(text: TeeText): List<TeeCheckValueCopyKey> =
        messages(text).mapNotNull { it.key as? TeeCheckValueCopyKey }

    private fun literalValues(text: TeeText): List<String> = buildList {
        fun visit(node: TeeText) {
            val args = when (node) {
                is TeeText.Literal -> {
                    add(node.value)
                    emptyList()
                }
                is TeeText.Message -> node.args
                is TeeText.Plural -> node.args
            }
            args.forEach { arg ->
                when (arg) {
                    is TeeTextArg.Literal -> add(arg.value)
                    is TeeTextArg.Nested -> visit(arg.text)
                    is TeeTextArg.Count -> Unit
                }
            }
        }
        visit(text)
    }

    @Test
    fun `rkp build metadata maps unauthenticated metadata missing informational and typed issue`() {
        val unauthenticated = rkpBuildMetadataCopy(TeeRkpState(serverSigned = false))
        assertEquals(
            listOf(
                TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
                TeeValueCopyKey.VAL_RKP_META_NOT_AUTHENTICATED,
                TeeValueCopyKey.VAL_RKP_META_INFORMATIONAL,
            ),
            valueKeys(unauthenticated),
        )
        val metadata = rkpBuildMetadataCopy(
            TeeRkpState(serverSigned = true, buildMetadata = "{1: \"APPROVED\"}"),
        )
        assertEquals(
            listOf(
                TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
                TeeValueCopyKey.VAL_RKP_META_METADATA,
                TeeValueCopyKey.VAL_RKP_META_INFORMATIONAL,
            ),
            valueKeys(metadata),
        )
        assertEquals(
            listOf(TeeTextArg.Literal("{1: \"APPROVED\"}")),
            messages(metadata).single { it.key == TeeValueCopyKey.VAL_RKP_META_METADATA }.args,
        )
        val missing = rkpBuildMetadataCopy(TeeRkpState(serverSigned = true))
        assertEquals(
            listOf(
                TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
                TeeValueCopyKey.VAL_RKP_META_NOT_INCLUDED,
                TeeValueCopyKey.VAL_RKP_META_INFORMATIONAL,
            ),
            valueKeys(missing),
        )
        val rawIssue = rkpBuildMetadataCopy(
            TeeRkpState(
                serverSigned = true,
                provisioningInfoIssue = "Invalid CBOR.",
                provisioningInfoIssueCopy = TeeText.Message(TeeValueCopyKey.VAL_RKP_PARSE_NOT_DER_CBOR),
            ),
        )
        assertEquals(
            listOf(
                TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
                TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
                TeeValueCopyKey.VAL_RKP_META_NOT_DECODED,
                TeeValueCopyKey.VAL_RKP_PARSE_NOT_DER_CBOR,
                TeeValueCopyKey.VAL_RKP_META_INFORMATIONAL,
            ),
            valueKeys(rawIssue),
        )
        val untypedIssue = rkpBuildMetadataCopy(
            TeeRkpState(serverSigned = true, provisioningInfoIssue = "Raw decoder diagnostic."),
        )
        assertTrue(literalValues(untypedIssue).contains("Raw decoder diagnostic."))
    }

    @Test
    fun `native status details and timing stats use typed keys while payload text stays raw`() {
        val base = baseArtifacts(native = NativeTeeSnapshot(trickyStoreDetails = "clean"))
        val clean = nativeValueCopy(base)
        assertEquals(TeeText.Message(TeeCheckValueCopyKey.CHK_NATIVE_CLEAN), clean)

        val missingLibrary = base.copy(
            native = NativeTeeSnapshot(
                collection = NativeCollectionStatus(NativeCollectionOutcome.LIBRARY_UNAVAILABLE, "so missing"),
            ),
        )
        assertEquals(
            TeeText.Message(
                TeeCheckValueCopyKey.CHK_NATIVE_PROBES_DID_NOT_RUN_DETAIL,
                listOf(TeeTextArg.Literal("so missing")),
            ),
            nativeValueCopy(missingLibrary),
        )
        val blankDetail = base.copy(
            native = NativeTeeSnapshot(
                collection = NativeCollectionStatus(NativeCollectionOutcome.BRIDGE_FAILED, "  "),
            ),
        )
        assertEquals(
            TeeText.Message(TeeCheckValueCopyKey.CHK_NATIVE_PROBES_DID_NOT_RUN),
            nativeValueCopy(blankDetail),
        )
        val payload = base.copy(native = NativeTeeSnapshot(trickyStoreDetails = "unexpected payload"))
        assertEquals(TeeText.Literal("unexpected payload"), nativeValueCopy(payload))

        val timed = base.copy(
            native = NativeTeeSnapshot(
                trickyStoreDetails = "clean",
                trickyStoreTimingRunCount = 4,
                trickyStoreTimingSuspiciousRunCount = 2,
                trickyStoreTimingMedianGapNs = 12000L,
                trickyStoreTimingGapMadNs = 2000L,
                trickyStoreTimingMedianNoiseFloorNs = 800L,
                trickyStoreTimingMedianRatioPercent = 250,
            ),
        )
        val copy = nativeValueCopy(timed)
        assertEquals(
            listOf(
                TeeCheckValueCopyKey.CHK_NEWLINE,
                TeeCheckValueCopyKey.CHK_NATIVE_CLEAN,
                TeeCheckValueCopyKey.CHK_NATIVE_TIMING_SUSPICIOUS_RUNS,
                TeeCheckValueCopyKey.CHK_NATIVE_TIMING_MEDIAN_GAP,
                TeeCheckValueCopyKey.CHK_NATIVE_TIMING_GAP_MAD,
                TeeCheckValueCopyKey.CHK_NATIVE_TIMING_NOISE_FLOOR,
                TeeCheckValueCopyKey.CHK_NATIVE_TIMING_MEDIAN_RATIO,
            ),
            checkKeys(copy).distinct(),
        )
        val suspicious = messages(copy).single {
            it.key == TeeCheckValueCopyKey.CHK_NATIVE_TIMING_SUSPICIOUS_RUNS
        }
        assertEquals(listOf(TeeTextArg.Literal("2"), TeeTextArg.Literal("4")), suspicious.args)
        assertEquals(
            listOf(TeeTextArg.Literal(formatNanoseconds(12000L))),
            messages(copy).single { it.key == TeeCheckValueCopyKey.CHK_NATIVE_TIMING_MEDIAN_GAP }.args,
        )
        assertEquals(
            listOf(TeeTextArg.Literal(formatNanoseconds(2000L))),
            messages(copy).single { it.key == TeeCheckValueCopyKey.CHK_NATIVE_TIMING_GAP_MAD }.args,
        )
        assertEquals(
            listOf(TeeTextArg.Literal(formatNanoseconds(800L))),
            messages(copy).single { it.key == TeeCheckValueCopyKey.CHK_NATIVE_TIMING_NOISE_FLOOR }.args,
        )
        assertEquals(
            listOf(TeeTextArg.Literal(formatRatioPercent(250))),
            messages(copy).single { it.key == TeeCheckValueCopyKey.CHK_NATIVE_TIMING_MEDIAN_RATIO }.args,
        )
    }

    @Test
    fun `reducer rows carry typed runtime copy for boot rkp isolated and native states`() {
        val boot = reducer.reduce(
            baseArtifacts().copy(
                bootConsistency = BootConsistencyResult(
                    vbmetaDigestMismatch = true,
                    runtimePropsAvailable = true,
                    runtimeVbmetaDigest = "ffee",
                ),
            ),
        )
        val bootRow = boot.sections.flatMap { it.items }.single { it.title == "Boot consistency" }
        assertTrue(bootRow.body.startsWith("Mismatch"))
        assertEquals(
            listOf(
                TeeValueCopyKey.VAL_BOOT_MISMATCH_DETAIL,
                TeeValueCopyKey.VAL_BOOT_REASON_DIGEST_MISMATCH,
            ),
            valueKeys(bootRow.copy!!.body),
        )

        val rkp = reducer.reduce(
            baseArtifacts(
                rkp = TeeRkpState(
                    provisioned = true,
                    serverSigned = true,
                    buildMetadata = "{1: \"APPROVED\"}",
                    provisioningInfoIssue = "raw issue",
                    provisioningInfoIssueCopy = TeeText.Message(TeeValueCopyKey.VAL_RKP_PARSE_NOT_DER_CBOR),
                ),
            ),
        )
        val rkpRow = rkp.sections.flatMap { it.items }.single { it.title == "RKP build metadata" }
        assertTrue(rkpRow.body.contains("{1: \"APPROVED\"}"))
        assertEquals(
            listOf(
                TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
                TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
                TeeValueCopyKey.VAL_RKP_META_METADATA,
                TeeValueCopyKey.VAL_RKP_PARSE_NOT_DER_CBOR,
                TeeValueCopyKey.VAL_RKP_META_INFORMATIONAL,
            ),
            valueKeys(rkpRow.copy!!.body),
        )

        val mismatch = IsolatedVbmetaObservation.compare(
            "ab".repeat(32),
            IsolatedVbmetaRead(99001, "0".repeat(64), "raw"),
        )
        val isolatedReport = reducer.reduce(baseArtifacts().copy(isolatedVbmeta = mismatch))
        assertEquals(TeeVerdict.CONSISTENT, isolatedReport.verdict)
        val isolatedRow = isolatedReport.sections.flatMap { it.items }
            .single { it.title == "Boot consistency" }
        val bootBody = isolatedRow.copy!!.body as TeeText.Message
        assertEquals(TeeValueCopyKey.VAL_BOOT_WITH_ISOLATED, bootBody.key)
        assertEquals(
            TeeValueCopyKey.VAL_ISOLATED_PROCESS_MISMATCH,
            ((bootBody.args[1] as TeeTextArg.Nested).text as TeeText.Message).key,
        )
        val summary = isolatedReport.copy!!.summary as TeeText.Message
        assertEquals(TeeReportCopyKey.SUMMARY_CONSISTENT_WITH_INDICATOR, summary.key)
        assertEquals(
            TeeText.Message(TeeValueCopyKey.VAL_ISOLATED_PROCESS_MISMATCH),
            (summary.args.single() as TeeTextArg.Nested).text,
        )

        val native = reducer.reduce(
            baseArtifacts(
                native = NativeTeeSnapshot(
                    collection = NativeCollectionStatus(NativeCollectionOutcome.LIBRARY_UNAVAILABLE, "so missing"),
                ),
            ),
        )
        val nativeRow = native.sections.flatMap { it.items }.single { it.title == "Native" }
        assertEquals(
            listOf(TeeCheckValueCopyKey.CHK_NATIVE_PROBES_DID_NOT_RUN_DETAIL),
            checkKeys(nativeRow.copy!!.body),
        )
        assertEquals(
            TeeRowCopyKey.ROW_NATIVE,
            (nativeRow.copy!!.title as TeeText.Message).key,
        )
    }
}
