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

import com.eltavine.duckdetector.features.tee.data.verification.keystore.OperationPruningResult
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSkipDetailCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeReportSkippedDetailCopyTest {

    @Test
    fun `skipped deep checks map every visible detail to a typed skip copy key`() {
        val artifacts = baseArtifacts().copy(
            deepChecksSkipped = true,
            pruning = OperationPruningResult(
                suspicious = false,
                operationsCreated = 0,
                invalidatedOperations = 0,
                detail = "Pruning probe skipped.",
            ),
        )
        val cases: List<Pair<TeeSkipDetailCopyKey, (TeeScanArtifacts) -> TeeText>> = listOf(
            TeeSkipDetailCopyKey.SKIP_IMPORT_KEY_NARRATIVE to ::importKeyNarrativeValueCopy,
            TeeSkipDetailCopyKey.SKIP_OPERATION_ERROR_PATH to ::operationErrorPathValueCopy,
            TeeSkipDetailCopyKey.SKIP_PRUNING to ::pruningValueCopy,
            TeeSkipDetailCopyKey.SKIP_BINDER_CHAIN to ::binderChainConsistencyValueCopy,
            TeeSkipDetailCopyKey.SKIP_GRANT_DOMAIN to ::grantDomainFullChainSplitValueCopy,
            TeeSkipDetailCopyKey.SKIP_SYNTHETIC_GRANT_GRANTEE to
                ::syntheticGrantGranteeBlindReadbackValueCopy,
            TeeSkipDetailCopyKey.SKIP_SYNTHETIC_GRANT_ACCESS_VECTOR to
                ::syntheticGrantGetKeyEntryAccessVectorBlindnessValueCopy,
            TeeSkipDetailCopyKey.SKIP_GRANT_SELF to ::grantSelfDomainFullChainSplitValueCopy,
            TeeSkipDetailCopyKey.SKIP_UPDATE_STALE to
                ::updateSubcomponentStaleResponsePersistenceValueCopy,
        )
        cases.forEach { (key, valueCopy) ->
            assertSkipKey(key, valueCopy(artifacts))
        }
    }

    @Test
    fun `post processing skip reasons select typed keys and raw probe details stay literal`() {
        val platform = baseArtifacts().copy(
            postProcessingSkipReason = TeePostProcessingSkipReason.PLATFORM_BELOW_ANDROID_15,
        )
        assertSkipKey(
            TeeSkipDetailCopyKey.SKIP_POST_PROCESSING_PLATFORM,
            postProcessingValueCopy(platform),
        )
        val keymint = baseArtifacts().copy(
            postProcessingSkipReason =
                TeePostProcessingSkipReason.HARDWARE_KEYMINT_TIER_UNAVAILABLE,
        )
        assertSkipKey(
            TeeSkipDetailCopyKey.SKIP_POST_PROCESSING_NO_KEYMINT,
            postProcessingValueCopy(keymint),
        )
        val raw = baseArtifacts().copy(deepChecksSkipped = false)
        val actual = raw.copy(
            postProcessingSkipReason = null,
            pruning = OperationPruningResult(false, 0, 0, "raw pruning failure"),
        )
        val outputs = listOf(
            importKeyNarrativeValueCopy(actual),
            operationErrorPathValueCopy(actual),
            pruningValueCopy(actual),
            binderChainConsistencyValueCopy(actual),
            grantDomainFullChainSplitValueCopy(actual),
            syntheticGrantGranteeBlindReadbackValueCopy(actual),
            syntheticGrantGetKeyEntryAccessVectorBlindnessValueCopy(actual),
            grantSelfDomainFullChainSplitValueCopy(actual),
            updateSubcomponentStaleResponsePersistenceValueCopy(actual),
            postProcessingValueCopy(actual),
        )
        assertTrue(flatten(outputs).none { it is TeeSkipDetailCopyKey })
    }

    private fun assertSkipKey(key: TeeSkipDetailCopyKey, text: TeeText) {
        assertTrue("Expected $key in ${flatten(listOf(text))}", key in flatten(listOf(text)))
    }

    private fun flatten(texts: List<TeeText>): List<Any> = buildList {
        fun visit(text: TeeText) {
            if (text !is DomainCopyText.Message<TeeCopyKey>) return
            add(text.key)
            text.args.forEach { arg ->
                if (arg is DomainCopyArg.Nested) visit(arg.text as TeeText)
            }
        }
        texts.forEach(::visit)
    }
}
