/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.lsposed.data.copy

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxContextValiditySnapshot
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedDirtyPolicyProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedRuntimeArtifactProbe
import com.eltavine.duckdetector.features.lsposed.data.probes.detailCopy
import com.eltavine.duckdetector.features.lsposed.data.repository.method
import com.eltavine.duckdetector.features.lsposed.data.repository.nativeTraceLabelCopy
import com.eltavine.duckdetector.features.lsposed.data.repository.signal
import com.eltavine.duckdetector.features.lsposed.data.startup.startupIoReference
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStartupIo
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoCounters
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoPair
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyId
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedText
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedTextArg
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedRuntimeCopyReachabilityTest {

    private val fingerprint = "google/sdk_gphone64_arm64/emu64a:15/AE3A.240806.043/12960925:userdebug/dev-keys"
    private val kernel = "6.6.30-android15-8-gdd9c02ccfe27-ab11987101-4k"
    private val reference = requireNotNull(startupIoReference(fingerprint, kernel, false))

    @Test
    fun `startup io exposes typed runtime copy for live reports without changing canonical evidence`() {
        val match = compare(13, 14, 16)
        val signal = requireNotNull(match.signal())
        val copy = requireNotNull(signal.copy)
        val value = copy.value.runtimeMessage(LSPosedRuntimeCopyKey.RT_STARTUP_SIGNAL_VALUE)
        assertTrue((value.args.single() as DomainCopyArg.Nested).text is DomainCopyText.Literal)
        copy.label.baseMessage(LSPosedCopyKey.ML_STARTUP_IO)
        val detail = copy.detail?.runtimeMessage(LSPosedRuntimeCopyKey.RT_STARTUP_DETAIL)
        requireNotNull(detail)
        val ids = detail.allIds()
        assertTrue(ids.containsAll(listOf(
            LSPosedRuntimeCopyKey.RT_STARTUP_COUNTERS,
            LSPosedRuntimeCopyKey.RT_STARTUP_MEDIAN,
            LSPosedRuntimeCopyKey.RT_STARTUP_SCORE,
            LSPosedRuntimeCopyKey.RT_STARTUP_CLOSING_NOTE,
        )))
        assertTrue(signal.value.startsWith("Δsyscw "))
        assertTrue(match.method().detail.contains("syscr  51"))

        val methodCopy = requireNotNull(match.method().copy)
        methodCopy.summary.runtimeMessage(LSPosedRuntimeCopyKey.RT_STARTUP_REVIEW_SUMMARY)
        methodCopy.detail?.runtimeMessage(LSPosedRuntimeCopyKey.RT_STARTUP_DETAIL)

        assertEquals(LSPosedRuntimeCopyKey.RT_STARTUP_NO_MATCH_SUMMARY, compare(5, 6, 7).method().copy?.summary?.key())
        assertEquals(LSPosedRuntimeCopyKey.RT_STARTUP_INCONCLUSIVE_SUMMARY, compare(6, 7, 14).method().copy?.summary?.key())
        assertEquals(
            LSPosedRuntimeCopyKey.RT_STARTUP_NO_MATCH_REFERENCE_SUMMARY,
            compare(12, 13, 14).copy(reference = null).method().copy?.summary?.key(),
        )
        val unsupported = compare(12, 13, 14).copy(supported = false).method()
        unsupported.copy?.summary?.runtimeMessage(LSPosedRuntimeCopyKey.RT_STARTUP_UNSUPPORTED_SUMMARY)
        unsupported.copy?.detail?.runtimeMessage(LSPosedRuntimeCopyKey.RT_STARTUP_UNSUPPORTED)
        val incomplete = compare(6, 7, 14).method()
        assertTrue(incomplete.copy?.detail?.allIds().orEmpty().contains(LSPosedRuntimeCopyKey.RT_STARTUP_SCORE))
        val unavailable = compare(6, 7, 14).copy(error = "EACCES").method()
        assertEquals(LSPosedRuntimeCopyKey.RT_STARTUP_UNAVAILABLE_SUMMARY, unavailable.copy?.summary?.key())
        assertTrue(unavailable.copy?.detail?.allIds().orEmpty().contains(LSPosedRuntimeCopyKey.RT_STARTUP_INCOMPLETE))
    }

    @Test
    fun `runtime artifact environment hits choose typed prompt by evidence source`() {
        val probe = LSPosedRuntimeArtifactProbe()
        fun envDetail(environment: Map<String, String>): Pair<String, LSPosedText> {
            val result = probe.evaluate(null, null, environment, "com.eltavine.duckdetector")
            assertTrue(result.available)
            val signal = result.signals.single()
            return signal.detail to requireNotNull(signal.copy?.detail)
        }

        val (nameRaw, nameCopy) = envDetail(mapOf("LSPOSED_FLAG" to "1"))
        assertEquals("Name: LSPOSED_FLAG=1", nameRaw)
        nameCopy.runtimeMessage(LSPosedRuntimeCopyKey.RT_ENV_NAME_DETAIL)

        val (valueRaw, valueCopy) = envDetail(mapOf("SAFE_KEY" to "liblsplant.so"))
        assertEquals("Value: SAFE_KEY=liblsplant.so", valueRaw)
        valueCopy.runtimeMessage(LSPosedRuntimeCopyKey.RT_ENV_VALUE_DETAIL)

        val (mixedRaw, mixedCopy) = envDetail(mapOf("LSPOSED_A" to "x", "SAFE_KEY" to "liblsplant.so"))
        assertEquals("Name: LSPOSED_A=x\nValue: SAFE_KEY=liblsplant.so", mixedRaw)
        mixedCopy.runtimeMessage(LSPosedRuntimeCopyKey.RT_ENV_MIXED_DETAIL)

        val missing = probe.evaluate(null, null, null, "com.eltavine.duckdetector")
        assertFalse(missing.available)
        assertEquals("Runtime artifact inputs were not readable from the current app context.", missing.failureReason)
        missing.failureCopy?.runtimeMessage(LSPosedRuntimeCopyKey.RT_RUNTIME_ARTIFACTS_FAILURE)
    }

    @Test
    fun `dirty policy result keeps raw narrative while exposing typed runtime status copy`() {
        val result = LSPosedDirtyPolicyProbe().run(
            SelinuxContextValiditySnapshot(
                dirtyPolicyAvailable = true,
                dirtyPolicyProbeAttempted = true,
                dirtyPolicyCarrierContext = "u:r:app_zygote:s0:c1,c2",
                dirtyPolicyCarrierMatchesExpected = true,
                dirtyPolicyControlsPassed = true,
                dirtyPolicyStable = true,
                dirtyPolicyQueryMethod = "android.os.SELinux.checkSELinuxAccess",
                dirtyPolicyAccessControlAllowed = true,
                dirtyPolicyNegativeControlRejected = true,
                dirtyPolicyMagiskBinderCallAllowed = true,
                dirtyPolicyKsuFileReadAllowed = false,
                dirtyPolicyLsposedFileReadAllowed = true,
                dirtyPolicyFailureReason = "raw oracle error",
            ),
        )
        result.notesCopy?.runtimeMessage(LSPosedRuntimeCopyKey.RT_DIRTY_NOTES)
        val detail = result.detailCopy.runtimeMessage(LSPosedRuntimeCopyKey.RT_DIRTY_DETAIL)
        val ids = detail.allIds()
        assertTrue(ids.containsAll(listOf(
            LSPosedRuntimeCopyKey.RT_CARRIER_OK,
            LSPosedRuntimeCopyKey.RT_YES,
            LSPosedRuntimeCopyKey.RT_PASSED,
            LSPosedRuntimeCopyKey.RT_STABLE,
            LSPosedRuntimeCopyKey.RT_RULE_ALLOWED,
            LSPosedRuntimeCopyKey.RT_RULE_DENIED,
            LSPosedRuntimeCopyKey.RT_RULE_UNKNOWN,
            LSPosedRuntimeCopyKey.RT_DIRTY_TRACK,
            LSPosedRuntimeCopyKey.RT_TRACK_TRUSTED,
            LSPosedRuntimeCopyKey.RT_DIRTY_FAILURE,
            LSPosedRuntimeCopyKey.RT_DIRTY_APPEND,
        )))
        assertTrue(result.detail.contains("raw oracle error"))
        assertTrue(result.notes.any { it.startsWith("Native dedicated=") })
    }

    @Test
    fun `known native labels map to runtime copy and unknown labels stay raw evidence`() {
        val known = mapOf(
            "LSPosed runtime mapping" to LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPOSED,
            "LSPosed package mapping" to LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_ORG_LSPOSED,
            "libXposed runtime mapping" to LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LIBXPOSED,
            "XposedBridge runtime mapping" to LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_XPOSEDBRIDGE,
            "Xposed API runtime mapping" to LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_XPOSED_API,
            "LSPlant runtime mapping" to LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPLANT,
            "LSPosed dex mapping" to LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPD_DEX,
            "LSPosed native mapping" to LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPD_SO,
            "LSPosed bridge mapping" to LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LIBLSPD,
            "EdXposed runtime mapping" to LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_EDXPOSED,
            "EdXposed native mapping" to LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LIBEDXP,
            "LSPatch runtime mapping" to LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPATCH,
            "Heap residual" to LSPosedRuntimeCopyKey.RT_NATIVE_HEAP_RESIDUAL,
            "Above-baseline ART ClassLoader count" to LSPosedRuntimeCopyKey.RT_NATIVE_ART_ABOVE_BASELINE,
        )
        known.forEach { (raw, expected) ->
            nativeTraceLabelCopy(raw).runtimeMessage(expected)
        }
        assertEquals(DomainCopyText.Literal("future native label"), nativeTraceLabelCopy("future native label"))
    }

    private fun compare(vararg deltas: Long) = LSPosedStartupIo(
        pairs = deltas.map { StartupIoPair(StartupIoCounters(51, 22 + it), StartupIoCounters(38, 22)) },
        reference = reference,
    )

    private fun DomainCopyText<*>.runtimeMessage(
        expected: LSPosedRuntimeCopyKey,
    ): DomainCopyText.Message<LSPosedCopyId> {
        val message = this as? DomainCopyText.Message<LSPosedCopyId>
            ?: error("Expected typed message, got $this")
        assertEquals(expected, message.key)
        assertTrue(message.key is LSPosedRuntimeCopyKey)
        return message
    }

    private fun DomainCopyText<*>.baseMessage(
        expected: LSPosedCopyKey,
    ): DomainCopyText.Message<LSPosedCopyId> {
        val message = this as? DomainCopyText.Message<LSPosedCopyId>
            ?: error("Expected typed message, got $this")
        assertEquals(expected, message.key)
        return message
    }

    private fun DomainCopyText<*>.key(): LSPosedCopyId =
        (this as? DomainCopyText.Message<LSPosedCopyId>)?.key
            ?: error("Expected typed message, got $this")

    private fun DomainCopyText<*>.allIds(): List<LSPosedCopyId> = when (this) {
        is DomainCopyText.Literal -> emptyList()
        is DomainCopyText.Message<*> -> listOf(key as? LSPosedCopyId ?: error("Non-LSPosed key: $key")) +
            args.flatMap { it.ids() }
        is DomainCopyText.Plural -> error("Runtime diagnostics are string-only")
        is DomainCopyText.Join -> error("Runtime diagnostics are string-only")
    }

    private fun DomainCopyArg<*>.ids(): List<LSPosedCopyId> = when (this) {
        is DomainCopyArg.Literal, is DomainCopyArg.Count -> emptyList()
        is DomainCopyArg.Nested -> text.allIds()
        is DomainCopyArg.Extra<*> -> emptyList()
    }
}
