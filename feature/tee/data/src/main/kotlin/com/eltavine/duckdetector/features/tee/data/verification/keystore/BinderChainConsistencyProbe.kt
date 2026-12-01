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

package com.eltavine.duckdetector.features.tee.data.verification.keystore

import android.os.Build
import com.eltavine.duckdetector.capability.attestation.data.AndroidKeyStoreTools
import java.nio.charset.StandardCharsets
import java.security.cert.X509Certificate
import java.util.Date

class BinderChainConsistencyProbe(
    private val binderClient: Keystore2PrivateBinderClient = Keystore2PrivateBinderClient(),
) {

    fun inspect(): BinderChainConsistencyResult {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return BinderChainConsistencyResult(
                executed = false,
                detail = "Binder chain consistency probe requires Android 12 or newer.",
            )
        }
        val alias = "duck_binder_chain_${System.nanoTime()}"
        var keyStore: java.security.KeyStore? = null
        return runCatching {
            val anyHookInstalled = KeystoreBinderCaptureHook.installHook()
            val hookInstalled = anyHookInstalled && KeystoreBinderCaptureHook.isKeystore2HookInstalled()
            if (!hookInstalled) {
                return@runCatching BinderChainConsistencyResult(
                    executed = true,
                    hookInstalled = false,
                    hookInstallFailed = !anyHookInstalled,
                    detail = if (anyHookInstalled) {
                        "Keystore1 fallback installed, but Keystore2 getKeyEntry/generateKey were not hooked."
                    } else {
                        "Binder capture hook bootstrap failed."
                    },
                )
            }
            // Like NativeTest, install the ServiceManager proxy before loading AndroidKeyStore:
            // loading it first can retain a pre-hook Binder and silently lose captures.
            val loadedKeyStore = AndroidKeyStoreTools.loadKeyStore()
            keyStore = loadedKeyStore
            val firstCycle = collectCycle(loadedKeyStore, alias)
            val secondCycle = if (firstCycle.generated) collectCycle(loadedKeyStore, alias) else null
            val cycles = listOfNotNull(firstCycle, secondCycle)
            val javaComparison = mergeComparisons(cycles.map { it.javaComparison })
            val generateComparison = mergeComparisons(cycles.map { it.generateComparison })
            val complete = cycles.size == 2 && cycles.all { it.coverageComplete }
            val deletion = if (cycles.last().generated) verifyDeleteEntryRemovesAlias(loadedKeyStore, alias) else AliasDeletion.NOT_RUN
            BinderChainConsistencyResult(
                executed = true,
                hookInstalled = true,
                keystoreChainAvailable = cycles.any { it.keystoreChain.isNotEmpty() },
                generateMaterialAvailable = cycles.any { it.generateChain.isNotEmpty() },
                binderMaterialAvailable = cycles.any { it.binderChain.isNotEmpty() },
                suspiciousLeafIssuerSpki = cycles.any { it.suspiciousLeafIssuerSpki },
                activeProbeRepeated = true,
                activeProbeSecondCycleSucceeded = cycles.size == 2 && cycles.all { it.succeeded },
                repeatedLifecycleContradiction = cycles.any { it.lifecycleContradiction },
                leafMatches = cycles.all { it.leafComparison == CertificateComparison.MATCH },
                chainMatches = javaComparison == CertificateComparison.MATCH,
                generateVsGetKeyEntryLeafMatches = cycles.none { it.generateLeafComparison == CertificateComparison.MISMATCH },
                generateVsGetKeyEntryChainMatches = generateComparison != CertificateComparison.MISMATCH,
                javaComparison = javaComparison,
                generateComparison = generateComparison,
                nativeTestFailureReasons = cycles.flatMapIndexed { index, cycle ->
                    cycle.nativeTestFailureReasons.map { "cycle${index + 1}: $it" }
                },
                coverageComplete = complete && deletion == AliasDeletion.REMOVED,
                deleteEntryRemovedAlias = deletion != AliasDeletion.RESIDUE,
                aliasMissingBeforeDelete = deletion == AliasDeletion.MISSING_BEFORE,
                deleteVerificationUnavailable = deletion == AliasDeletion.UNAVAILABLE,
                keystoreChainLength = cycles.last().keystoreChain.size,
                binderChainLength = cycles.last().binderChain.size,
                detail = cycles.mapIndexed { index, cycle ->
                    "cycle${index + 1} ${cycle.failureLabel}: ${cycle.detail}"
                }.joinToString("; ") + "; deleteEntryRemovedAlias=$deletion",
            )
        }.getOrElse { throwable ->
            BinderChainConsistencyResult(
                executed = true,
                detail = binderClient.describeThrowable(throwable),
            )
        }.also {
            keyStore?.let { store -> AndroidKeyStoreTools.safeDelete(store, alias) }
            KeystoreBinderCaptureHook.restore()
        }
    }

    private fun collectCycle(keyStore: java.security.KeyStore, alias: String): ActiveCycleResult =
        runCatching { runActiveCycle(keyStore, alias) }.getOrElse {
            ActiveCycleResult.failure(failureLabel = "collection failed", detail = binderClient.describeThrowable(it))
        }

    private fun runActiveCycle(
        keyStore: java.security.KeyStore,
        alias: String,
    ): ActiveCycleResult {
        KeystoreBinderCaptureHook.resetCaptures()
        val challenge = Date().toString().toByteArray(StandardCharsets.UTF_8)
        runCatching {
            AndroidKeyStoreTools.generateSigningEcKey(
                keyStore = keyStore,
                alias = alias,
                subject = "CN=DuckDetector Binder Chain, O=Eltavine",
                useStrongBox = false,
                challenge = challenge,
            )
        }.onFailure { throwable ->
            return ActiveCycleResult.failure(
                failureLabel = "generate failed",
                detail = binderClient.describeThrowable(throwable),
            )
        }
        val errors = mutableListOf<String>()
        val generate = KeystoreBinderCaptureHook.generateReply(alias)
        val privateKey = runCatching { AndroidKeyStoreTools.readPrivateKey(keyStore, alias) }
            .getOrElse { errors += binderClient.describeThrowable(it); null }
        val lifecycleContradiction = privateKey == null && queryAlias(alias) == AliasPresence.ABSENT
        val signed = privateKey != null && runCatching {
            AndroidKeyStoreTools.signData(privateKey, challenge)
            true
        }.getOrElse { errors += binderClient.describeThrowable(it); false }
        if (!signed) errors += "Private key or signing unavailable"
        KeystoreBinderCaptureHook.clearEntryReply(alias)
        val keystoreChain = runCatching { AndroidKeyStoreTools.readCertificateChain(keyStore, alias) }
            .getOrElse { errors += binderClient.describeThrowable(it); emptyList() }
        val javaCapture = KeystoreBinderCaptureHook.entryReply(alias)
        var directResponseAvailable = false
        val directReply = runCatching {
            val service = binderClient.getUnhookedKeystoreService() ?: error("Keystore2 service unavailable")
            val response = binderClient.getKeyEntryResponse(service, binderClient.createKeyDescriptor(alias))
            directResponseAvailable = response != null
            KeystoreBinderCaptureHook.readEntryReply(response)
        }.getOrElse { errors += binderClient.describeThrowable(it); null }

        val javaDer = runCatching { keystoreChain.map(X509Certificate::getEncoded) }.getOrDefault(emptyList())
        val generateChain = BinderCertificateMaterial.parseReply(generate)
        val generateLeaf = generate?.leaf
        val entries = listOf(javaCapture, directReply)
        val chains = entries.map(BinderCertificateMaterial::parseReply)
        val leaves = entries.map { it?.leaf }
        val leafComparison = mergeComparisons(leaves.map { compareLeaf(javaDer.firstOrNull(), it) })
        val generateLeafComparison = mergeComparisons(leaves.map { compareLeaf(generateLeaf, it) })
        val javaChainComparison = mergeComparisons(chains.map { compareChain(javaDer, it) })
        val generateChainComparison = mergeComparisons(chains.map { compareChain(generateChain, it) })
        val directCaptureComparison = mergeComparisons(listOf(
            compareLeaf(leaves[0], leaves[1]), compareChain(chains[0], chains[1]),
        ))
        // NativeTest KeyAttestation.checkCertificate only compares the certificates
        // intercepted on the Java KeyStore path. An independent raw Binder read
        // must not turn a missing intercepted getKeyEntry/generateKey into INFO.
        val nativeTestFailureReasons = buildList {
            if (javaDer.isNotEmpty() && javaCapture?.leaf == null) {
                add("NativeTest: intercepted getKeyEntry leaf missing after Java certificate retrieval")
            }
            if (javaDer.isNotEmpty() && javaCapture?.leaf != null && generate?.leaf == null) {
                add("NativeTest: intercepted generateKey leaf missing after successful generation")
            }
            if (javaDer.size == 1 && javaCapture?.leaf != null) {
                add("NativeTest: issuer certificate missing from generated Java chain")
            }
        }
        val legacyJavaDifference = entries.any { BinderCertificateMaterial.previousChainDiffers(javaDer, it) }
        val javaComparison = mergeComparisons(listOf(leafComparison, javaChainComparison, directCaptureComparison,
            if (legacyJavaDifference) CertificateComparison.MISMATCH else CertificateComparison.UNAVAILABLE))
        val legacyGenerateDifference = entries.any { BinderCertificateMaterial.previousReplyDiffers(generate, it) }
        val generateComparison = mergeComparisons(listOf(generateLeafComparison, generateChainComparison,
            if (legacyGenerateDifference) CertificateComparison.MISMATCH else CertificateComparison.UNAVAILABLE))
        val complete = signed && javaDer.isNotEmpty() && generateChain.isNotEmpty() && chains.all { it.isNotEmpty() }
        // Keep the original active-operation requirements separate from the added
        // three-source comparison coverage. Upstream Duck already required a
        // successful explicit getKeyEntry response; keep that failure semantics.
        // Missing an additional Java capture alone cannot alter active success;
        // NativeTest's independent missing-capture positives remain above.
        val activeSucceeded = signed && javaDer.isNotEmpty() && directResponseAvailable &&
            (generateChain.isNotEmpty() || chains.any { it.isNotEmpty() })
        return ActiveCycleResult(
            succeeded = activeSucceeded,
            coverageComplete = complete,
            generated = true,
            keystoreChain = keystoreChain,
            binderChain = chains.firstOrNull { it.isNotEmpty() }.orEmpty(),
            generateChain = generateChain,
            suspiciousLeafIssuerSpki = hasLeafIssuerSpkiEquality(keystoreChain),
            leafComparison = leafComparison,
            generateLeafComparison = generateLeafComparison,
            javaComparison = javaComparison,
            generateComparison = generateComparison,
            nativeTestFailureReasons = nativeTestFailureReasons,
            lifecycleContradiction = lifecycleContradiction,
            detail = "java/captured/direct=$javaChainComparison; generate/entries=$generateChainComparison; " +
                "leaf=$leafComparison, generateLeaf=$generateLeafComparison, captured/direct=$directCaptureComparison; " +
                "chains=${javaDer.size}/${chains[0].size}/${chains[1].size}; ${errors.joinToString("; ")}",
        )
    }

    private fun compareLeaf(left: ByteArray?, right: ByteArray?): CertificateComparison =
        comparisonState(left != null && right != null, left != null && right != null && !left.contentEquals(right))

    private fun compareChain(left: List<ByteArray>, right: List<ByteArray>): CertificateComparison =
        comparisonState(left.isNotEmpty() && right.isNotEmpty(), !chainsEqualDer(left, right))

    private fun hasLeafIssuerSpkiEquality(chain: List<X509Certificate>): Boolean {
        if (chain.size < 2) return false
        val leafSpki = chain[0].publicKey.encoded
        val issuerSpki = chain[1].publicKey.encoded
        return leafSpki.contentEquals(issuerSpki)
    }

    // AndroidKeyStoreSpi.getKeyMetadata returns null for *all* KeyStoreException
    // values, not only KEY_NOT_FOUND. Use the existing typed service error path.
    private fun queryAlias(alias: String): AliasPresence {
        val service = runCatching { binderClient.getUnhookedKeystoreService() }.getOrNull() ?: return AliasPresence.UNAVAILABLE
        return runCatching {
            if (binderClient.getKeyEntryResponse(service, binderClient.createKeyDescriptor(alias)) != null)
                AliasPresence.PRESENT else AliasPresence.UNAVAILABLE
        }.getOrElse {
            if (binderClient.extractServiceSpecificErrorCode(it) == 7) AliasPresence.ABSENT
            else AliasPresence.UNAVAILABLE
        }
    }

    private fun verifyDeleteEntryRemovesAlias(keyStore: java.security.KeyStore, alias: String): AliasDeletion =
        when (queryAlias(alias)) {
            AliasPresence.ABSENT -> AliasDeletion.MISSING_BEFORE
            AliasPresence.UNAVAILABLE -> AliasDeletion.UNAVAILABLE
            AliasPresence.PRESENT -> runCatching {
                keyStore.deleteEntry(alias)
                keyStore.load(null)
                when (queryAlias(alias)) {
                    AliasPresence.ABSENT -> AliasDeletion.REMOVED
                    AliasPresence.PRESENT -> AliasDeletion.RESIDUE
                    AliasPresence.UNAVAILABLE -> AliasDeletion.UNAVAILABLE
                }
            }.getOrDefault(AliasDeletion.UNAVAILABLE)
        }

    private fun chainsEqualDer(left: List<ByteArray>, right: List<ByteArray>): Boolean {
        return left.size == right.size && left.zip(right).all { (a, b) -> a.contentEquals(b) }
    }


}

enum class CertificateComparison { MATCH, MISMATCH, UNAVAILABLE }

internal fun comparisonState(available: Boolean, mismatch: Boolean): CertificateComparison = when {
    !available -> CertificateComparison.UNAVAILABLE
    mismatch -> CertificateComparison.MISMATCH
    else -> CertificateComparison.MATCH
}

data class BinderChainConsistencyResult(
    val executed: Boolean,
    val hookInstalled: Boolean = false,
    val keystoreChainAvailable: Boolean = false,
    val generateMaterialAvailable: Boolean = false,
    val binderMaterialAvailable: Boolean = false,
    val suspiciousLeafIssuerSpki: Boolean = false,
    val activeProbeRepeated: Boolean = false,
    val activeProbeSecondCycleSucceeded: Boolean = false,
    val leafMatches: Boolean = false,
    val chainMatches: Boolean = false,
    val generateVsGetKeyEntryLeafMatches: Boolean = true,
    val generateVsGetKeyEntryChainMatches: Boolean = true,
    val deleteEntryRemovedAlias: Boolean = true,
    val keystoreChainLength: Int = 0,
    val binderChainLength: Int = 0,
    val detail: String,
    val hookInstallFailed: Boolean = false,
    val repeatedLifecycleContradiction: Boolean = false,
    val aliasMissingBeforeDelete: Boolean = false,
    val deleteVerificationUnavailable: Boolean = false,
    val nativeTestFailureReasons: List<String> = emptyList(),
    val javaComparison: CertificateComparison = comparisonState(
        keystoreChainAvailable && binderMaterialAvailable && activeProbeSecondCycleSucceeded, !chainMatches,
    ),
    val generateComparison: CertificateComparison = comparisonState(
        generateMaterialAvailable && binderMaterialAvailable && activeProbeSecondCycleSucceeded,
        !generateVsGetKeyEntryLeafMatches || !generateVsGetKeyEntryChainMatches,
    ),
    val coverageComplete: Boolean = activeProbeSecondCycleSucceeded &&
        javaComparison != CertificateComparison.UNAVAILABLE && generateComparison != CertificateComparison.UNAVAILABLE,
)

private enum class AliasPresence { PRESENT, ABSENT, UNAVAILABLE }

private enum class AliasDeletion { NOT_RUN, UNAVAILABLE, MISSING_BEFORE, REMOVED, RESIDUE }

private data class ActiveCycleResult(
    val succeeded: Boolean,
    val coverageComplete: Boolean = false,
    val keystoreChain: List<X509Certificate>,
    val binderChain: List<ByteArray>,
    val generateChain: List<ByteArray>,
    val suspiciousLeafIssuerSpki: Boolean = false,
    val generated: Boolean = false,
    val leafComparison: CertificateComparison = CertificateComparison.UNAVAILABLE,
    val generateLeafComparison: CertificateComparison = CertificateComparison.UNAVAILABLE,
    val javaComparison: CertificateComparison = CertificateComparison.UNAVAILABLE,
    val generateComparison: CertificateComparison = CertificateComparison.UNAVAILABLE,
    val nativeTestFailureReasons: List<String> = emptyList(),
    val failureLabel: String = "",
    val lifecycleContradiction: Boolean = false,
    val detail: String,
) {
    companion object {
        fun failure(failureLabel: String, detail: String) = ActiveCycleResult(
            succeeded = false, keystoreChain = emptyList(), binderChain = emptyList(),
            generateChain = emptyList(), failureLabel = failureLabel, detail = detail,
        )
    }
}

internal fun mergeComparisons(values: List<CertificateComparison>): CertificateComparison = when {
    CertificateComparison.MISMATCH in values -> CertificateComparison.MISMATCH
    CertificateComparison.MATCH in values -> CertificateComparison.MATCH
    else -> CertificateComparison.UNAVAILABLE
}
