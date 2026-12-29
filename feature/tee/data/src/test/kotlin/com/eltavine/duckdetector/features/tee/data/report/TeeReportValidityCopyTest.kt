/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustResult
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityIssue
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityIssueKind
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityPolicyStatus
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class TeeReportValidityCopyTest {

    private fun issue(
        index: Int,
        policy: CertificateValidityPolicyStatus,
        failure: String = "ExpiredException",
    ) = CertificateValidityIssue(
        certificateIndex = index,
        kind = CertificateValidityIssueKind.EXPIRED,
        policyStatus = policy,
        failureName = failure,
        summary = "canonical summary",
    )

    private fun enforced(index: Int, failure: String = "ExpiredException") =
        issue(index, CertificateValidityPolicyStatus.ENFORCED, failure)

    private fun exempt(index: Int) =
        issue(index, CertificateValidityPolicyStatus.EXEMPT_LEGACY_FACTORY_EXPIRY)

    @Test
    fun `single validity issue selects key by policy and carries count plus failure literal`() {
        val enforcedText = certificateValidityIssueCopy(enforced(index = 1, failure = "NotYetValid")) as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeIndicatorCopyKey.IND_CERT_VALIDITY_ISSUE_BODY, enforcedText.key)
        assertEquals(
            listOf(DomainCopyArg.Count(2L), DomainCopyArg.Literal("NotYetValid")),
            enforcedText.args,
        )
        val exemptText = certificateValidityIssueCopy(exempt(index = 0)) as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeIndicatorCopyKey.IND_CERT_EXPIRED_LEGACY_BODY, exemptText.key)
        assertEquals(listOf(DomainCopyArg.Count(1L)), exemptText.args)
    }

    @Test
    fun `clean trust has no consolidated validity copy`() {
        assertNull(certificateValidityDetailCopy(CertificateTrustResult()))
    }

    @Test
    fun `single exempt issue expands certificate slot and still-trusted sentence`() {
        val detail = certificateValidityDetailCopy(
            CertificateTrustResult(validityIssues = listOf(exempt(index = 1)))
        ) as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeIndicatorCopyKey.IND_LEGACY_FACTORY_STILL_TRUSTED_BODY, detail.key)
        val slots = (detail.args.single() as DomainCopyArg.Nested).text as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeValueCopyKey.VAL_CERT_SLOT, slots.key)
        assertEquals(listOf(DomainCopyArg.Count(2L)), slots.args)
    }

    @Test
    fun `multiple exempt issues join localized certificate slots with comma-space`() {
        val detail = certificateValidityDetailCopy(
            CertificateTrustResult(validityIssues = listOf(exempt(0), exempt(2)))
        ) as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeIndicatorCopyKey.IND_LEGACY_FACTORY_STILL_TRUSTED_BODY, detail.key)
        val joined = (detail.args.single() as DomainCopyArg.Nested).text as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeValueCopyKey.VAL_LIST_COMMA_SPACE_PAIR, joined.key)
        val slots = joined.args.map { (it as DomainCopyArg.Nested).text as DomainCopyText.Message<TeeCopyKey> }
        assertEquals(listOf(TeeValueCopyKey.VAL_CERT_SLOT, TeeValueCopyKey.VAL_CERT_SLOT), slots.map { it.key })
        assertEquals(listOf(DomainCopyArg.Count(1L)), slots.first().args)
        assertEquals(listOf(DomainCopyArg.Count(3L)), slots.last().args)
    }

    @Test
    fun `enforced plus exempt joins issue sentence with expired-trusted sentence`() {
        val detail = certificateValidityDetailCopy(
            CertificateTrustResult(
                validityIssues = listOf(
                    exempt(0),
                    enforced(2, "CertificateExpiredException"),
                    enforced(3, "CertificateNotYetValidException"),
                ),
            )
        ) as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeValueCopyKey.VAL_LIST_SPACE_PAIR, detail.key)
        val joinedParts = detail.args.map { (it as DomainCopyArg.Nested).text as DomainCopyText.Message<TeeCopyKey> }
        val flattened = flatten(detail)
        val issueKeys = flattened.filter { it.key == TeeIndicatorCopyKey.IND_CERT_VALIDITY_ISSUE_BODY }
        assertEquals(2, issueKeys.size)
        assertEquals(
            listOf(DomainCopyArg.Count(3L), DomainCopyArg.Literal("CertificateExpiredException")),
            issueKeys.first().args,
        )
        assertEquals(
            listOf(DomainCopyArg.Count(4L), DomainCopyArg.Literal("CertificateNotYetValidException")),
            issueKeys.last().args,
        )
        val exemptSentence = flattened.single {
            it.key == TeeIndicatorCopyKey.IND_LEGACY_FACTORY_EXPIRED_TRUSTED_BODY
        }.args.single() as DomainCopyArg.Nested
        val slot = (exemptSentence.text as DomainCopyText.Message<TeeCopyKey>)
        assertEquals(TeeValueCopyKey.VAL_CERT_SLOT, slot.key)
        assertEquals(listOf(DomainCopyArg.Count(1L)), slot.args)
        assertEquals(2, joinedParts.size)
        assertEquals(TeeValueCopyKey.VAL_LIST_SPACE_PAIR, joinedParts.first().key)
        assertEquals(TeeIndicatorCopyKey.IND_LEGACY_FACTORY_EXPIRED_TRUSTED_BODY, joinedParts.last().key)
    }

    private fun flatten(text: TeeText): List<DomainCopyText.Message<TeeCopyKey>> = buildList {
        if (text is DomainCopyText.Message<TeeCopyKey>) {
            add(text)
            text.args.forEach { arg ->
                if (arg is DomainCopyArg.Nested) addAll(flatten(arg.text as TeeText))
            }
        }
    }
}
