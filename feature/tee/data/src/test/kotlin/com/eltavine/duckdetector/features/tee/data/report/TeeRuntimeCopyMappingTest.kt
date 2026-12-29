package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.capability.attestation.data.AttestedDeviceInfo
import com.eltavine.duckdetector.capability.attestation.data.BootConsistencyResult
import com.eltavine.duckdetector.capability.attestation.data.RootOfTrustSnapshot
import com.eltavine.duckdetector.capability.helperprocess.data.IsolatedVbmetaRead
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import org.junit.Assert.assertEquals
import org.junit.Test

class TeeRuntimeCopyMappingTest {

    private fun messages(text: TeeText): List<DomainCopyText.Message<TeeCopyKey>> = buildList {
        fun visit(node: TeeText) {
            if (node !is DomainCopyText.Message<TeeCopyKey>) return
            add(node)
            node.args.forEach { arg -> if (arg is DomainCopyArg.Nested) visit(arg.text as TeeText) }
        }
        visit(text)
    }

    private fun valueKeys(text: TeeText): List<TeeValueCopyKey> =
        messages(text).mapNotNull { it.key as? TeeValueCopyKey }

    private fun withBoot(
        result: BootConsistencyResult = baseArtifacts().bootConsistency,
        root: RootOfTrustSnapshot? = baseArtifacts().snapshot.rootOfTrust,
    ): TeeScanArtifacts {
        val base = baseArtifacts()
        return base.copy(
            bootConsistency = result,
            snapshot = base.snapshot.copy(rootOfTrust = root),
        )
    }

    @Test
    fun `boot detail maps each typed reason and preserves raw states`() {
        val base = withBoot()
        val root = base.snapshot.rootOfTrust!!
        val result = base.bootConsistency
        val matched = bootConsistencyDetailCopy(base)
        assertEquals(DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_BOOT_REASON_MATCHED), matched)

        val issues = bootConsistencyDetailCopy(
            withBoot(
                BootConsistencyResult(
                    vbmetaDigestMismatch = true,
                    vbmetaDigestMissingWhileAttestedHashPresent = true,
                    verifiedBootHashAllZeros = true,
                    verifiedBootKeyAllZeros = true,
                ),
            ),
        )
        assertEquals(
            listOf(
                TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
                TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
                TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
                TeeValueCopyKey.VAL_BOOT_REASON_DIGEST_MISMATCH,
                TeeValueCopyKey.VAL_BOOT_REASON_DIGEST_MISSING,
                TeeValueCopyKey.VAL_BOOT_REASON_HASH_ZEROS,
                TeeValueCopyKey.VAL_BOOT_REASON_KEY_ZEROS,
            ),
            valueKeys(issues),
        )

        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_BOOT_REASON_FAILED),
            bootConsistencyDetailCopy(withBoot(root = root.copy(verifiedBootState = "Failed"))),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_BOOT_REASON_UNVERIFIED),
            bootConsistencyDetailCopy(withBoot(root = root.copy(verifiedBootState = "Unverified"))),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_BOOT_REASON_VERIFIED_UNLOCKED),
            bootConsistencyDetailCopy(withBoot(root = root.copy(deviceLocked = false))),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_BOOT_REASON_PROPS_UNAVAILABLE),
            bootConsistencyDetailCopy(
                withBoot(result = result.copy(runtimePropsAvailable = false)),
            ),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(
                TeeValueCopyKey.VAL_BOOT_REASON_STATE_ONLY,
                listOf(DomainCopyArg.Nested(DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_BOOT_STATE_UNKNOWN))),
            ),
            bootConsistencyDetailCopy(
                withBoot(
                    result = result.copy(runtimeComparisonPerformed = false),
                    root = root.copy(verifiedBootState = "Unknown"),
                ),
            ),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(
                TeeValueCopyKey.VAL_BOOT_REASON_STATE_ONLY,
                listOf(DomainCopyArg.Nested(DomainCopyText.Literal("CustomState"))),
            ),
            bootConsistencyDetailCopy(
                withBoot(
                    result = result.copy(runtimeComparisonPerformed = false),
                    root = root.copy(verifiedBootState = "CustomState"),
                ),
            ),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_BOOT_REASON_NO_ATTESTED_HASH),
            bootConsistencyDetailCopy(
                withBoot(
                    result = result.copy(runtimeComparisonPerformed = false),
                    root = root.copy(verifiedBootHashHex = null),
                ),
            ),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_BOOT_REASON_RUNTIME_UNAVAILABLE),
            bootConsistencyDetailCopy(withBoot(result = result.copy(runtimeVbmetaDigest = null))),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_BOOT_REASON_ROOT_MISSING),
            bootConsistencyDetailCopy(withBoot(root = null)),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_BOOT_REASON_UNAVAILABLE),
            bootConsistencyDetailCopy(
                withBoot(
                    result = result.copy(detail = "Boot consistency check unavailable."),
                    root = null,
                ),
            ),
        )
    }

    @Test
    fun `boot value nests typed detail beside typed isolated state`() {
        val compared = withBoot(result = withBoot().bootConsistency.copy(runtimeComparisonPerformed = true))
        val artifacts = compared.copy(
            isolatedVbmeta = IsolatedVbmetaObservation.compare(
                null,
                IsolatedVbmetaRead(99001, "ab".repeat(32), "ok"),
                "ab".repeat(32),
            ),
        )
        val copy = bootConsistencyCopy(artifacts)

        assertEquals(TeeValueCopyKey.VAL_BOOT_WITH_ISOLATED, (copy as DomainCopyText.Message<TeeCopyKey>).key)
        val main = (copy.args[0] as DomainCopyArg.Nested).text
        assertEquals(TeeValueCopyKey.VAL_BOOT_MATCHED_DETAIL, (main as DomainCopyText.Message<TeeCopyKey>).key)
        val isolated = (copy.args[1] as DomainCopyArg.Nested).text
        assertEquals(TeeValueCopyKey.VAL_ISOLATED_MAIN_UNAVAILABLE_TRUSTED, (isolated as DomainCopyText.Message<TeeCopyKey>).key)
    }

    @Test
    fun `isolated vbmeta maps every comparison branch and keeps helper diagnostics raw`() {
        val hash = "ab".repeat(32)
        val zero = "0".repeat(64)
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_ISOLATED_NOT_RUN),
            IsolatedVbmetaObservation().detailCopy,
        )
        fun check(
            expected: TeeValueCopyKey?,
            main: String?,
            value: String?,
            uid: Int? = 99001,
            trusted: String? = null,
            detail: String,
            rawDetail: Boolean = false,
        ) {
            val observation = IsolatedVbmetaObservation.compare(main, IsolatedVbmetaRead(uid, value, "helper raw"), trusted)
            assertEquals(expected, (observation.detailCopy as? DomainCopyText.Message<TeeCopyKey>)?.key)
            assertEquals(!rawDetail, observation.detailCopy is DomainCopyText.Message<TeeCopyKey>)
            assertEquals(detail, observation.detail)
        }
        // Invalid or missing isolated digest stays a typed unavailable state.
        check(
            TeeValueCopyKey.VAL_ISOLATED_DIGEST_INVALID,
            hash,
            "invalid",
            detail = "Isolated digest absent or invalid.",
        )
        // A missing helper uid keeps the helper's own diagnostic literal via a null typed copy.
        check(null, hash, hash, uid = null, detail = "helper raw", rawDetail = true)
        check(
            TeeValueCopyKey.VAL_ISOLATED_TRUSTED_MISMATCH,
            hash,
            zero,
            trusted = hash,
            detail = "Isolated VBMeta digest differs from the trusted attested boot hash.",
        )
        check(
            TeeValueCopyKey.VAL_ISOLATED_MAIN_UNAVAILABLE_TRUSTED,
            null,
            hash,
            trusted = hash,
            detail = "Isolated digest matched attestation; main process digest unavailable.",
        )
        check(
            TeeValueCopyKey.VAL_ISOLATED_MAIN_UNAVAILABLE,
            null,
            hash,
            detail = "Main process digest unavailable; no trusted comparison.",
        )
        check(
            TeeValueCopyKey.VAL_ISOLATED_PROCESS_MISMATCH,
            hash,
            zero,
            detail = "Main and isolated process reported different valid VBMeta digests.",
        )
        check(
            TeeValueCopyKey.VAL_ISOLATED_ALL_ZERO,
            zero,
            zero,
            detail = "Both process digests are all zero; authenticity not established.",
        )
        check(
            TeeValueCopyKey.VAL_ISOLATED_TRUSTED_MATCH,
            hash,
            hash,
            trusted = hash,
            detail = "Both process digests matched the trusted attested boot hash.",
        )
        check(
            TeeValueCopyKey.VAL_ISOLATED_MATCH,
            hash,
            hash,
            detail = "Main and isolated process digests matched.",
        )
    }

    @Test
    fun `device labels follow canonical order and unique suffix stays typed`() {
        val snapshot = baseArtifacts().snapshot
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(
                TeeValueCopyKey.VAL_LIST_COMMA_SPACE_PAIR,
                listOf(
                    DomainCopyArg.Nested(DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_DEVICE_LABEL_BRAND)),
                    DomainCopyArg.Nested(DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_DEVICE_LABEL_DEVICE)),
                ),
            ),
            deviceInfoCopy(snapshot),
        )
        val full = snapshot.copy(
            deviceInfo = AttestedDeviceInfo(
                brand = "b", device = "d", product = "p", manufacturer = "m", model = "mo",
                serial = "s", imei = "i1", secondImei = "i2", meid = "me",
            ),
            deviceUniqueAttestation = true,
        )
        val copy = deviceInfoCopy(full) as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeValueCopyKey.VAL_DEVICE_UNIQUE_SUFFIX, copy.key)
        val joinedKeys = valueKeys((copy.args.single() as DomainCopyArg.Nested).text as TeeText)
        assertEquals(8, joinedKeys.count { it == TeeValueCopyKey.VAL_LIST_COMMA_SPACE_PAIR })
        assertEquals(
            listOf(
                TeeValueCopyKey.VAL_DEVICE_LABEL_BRAND,
                TeeValueCopyKey.VAL_DEVICE_LABEL_DEVICE,
                TeeValueCopyKey.VAL_DEVICE_LABEL_PRODUCT,
                TeeValueCopyKey.VAL_DEVICE_LABEL_MANUFACTURER,
                TeeValueCopyKey.VAL_DEVICE_LABEL_MODEL,
                TeeValueCopyKey.VAL_DEVICE_LABEL_SERIAL,
                TeeValueCopyKey.VAL_DEVICE_LABEL_IMEI,
                TeeValueCopyKey.VAL_DEVICE_LABEL_SECOND_IMEI,
                TeeValueCopyKey.VAL_DEVICE_LABEL_MEID,
            ),
            joinedKeys.filter { it != TeeValueCopyKey.VAL_LIST_COMMA_SPACE_PAIR },
        )
        val missing = snapshot.copy(deviceInfo = AttestedDeviceInfo(), deviceUniqueAttestation = false)
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_DEVICE_NOT_INCLUDED),
            deviceInfoCopy(missing),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_DEVICE_NO_COMPARABLE_IDS),
            deviceInfoCopy(missing.copy(deviceUniqueAttestation = true)),
        )
    }
}
