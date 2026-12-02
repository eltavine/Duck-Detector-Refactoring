/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.tee.data.verification.strongbox

import android.content.pm.PackageManager
import android.os.Process
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.eltavine.duckdetector.capability.attestation.data.AndroidAttestationCollector
import com.eltavine.duckdetector.capability.attestation.data.AndroidKeyStoreTools
import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustAnalyzer
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidationStatus
import com.eltavine.duckdetector.capability.attestation.data.GoogleAttestationRootStore
import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.features.tee.data.verification.certificate.SystemAttestationChainVerifier
import java.security.KeyStore
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Runs only the production StrongBox attestation collector and chain assessment. */
@RunWith(AndroidJUnit4::class)
class StrongBoxCertificateChainRuntimeTest {
    @Test
    fun verifyStrongBoxCertificateChainTwice() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val arguments = InstrumentationRegistry.getArguments()
        val scopeLabel = arguments.getString("scopeLabel") ?: "unspecified"
        val expectedFailure = arguments.getString("expectedChainFailure")?.let { value ->
            require(value == "true" || value == "false") {
                "expectedChainFailure must be true or false"
            }
            value.toBoolean()
        }
        val collector = AndroidAttestationCollector()
        val chainVerifier = SystemAttestationChainVerifier(CertificateTrustAnalyzer(GoogleAttestationRootStore(context)))
        val keyStore = AndroidKeyStoreTools.loadKeyStore()
        val seenPublicKeys = mutableSetOf<String>()

        log("scope=$scopeLabel uid=${Process.myUid()} package=${context.packageName}" +
            " advertised=${context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)}" +
            " expectedChainFailure=$expectedFailure")

        repeat(2) { iteration ->
            val run = iteration + 1
            val aliasesBefore = collectorAliases(keyStore)
            try {
                // The collector owns a fresh alias/challenge and deletes its key before returning.
                val snapshot = collector.collect(useStrongBox = true)
                val chain = snapshot.rawCertificates
                val challengeVerified = snapshot.challengeVerified
                val tier = snapshot.tier
                val error = snapshot.errorMessage
                log("scope=$scopeLabel run=$run chainLength=${chain.size}" +
                    " challengeVerified=$challengeVerified" +
                    " challenge=${snapshot.challengeSummary}" +
                    " tier=$tier attestationTier=${snapshot.attestationTier}" +
                    " keymasterTier=${snapshot.keymasterTier} error=$error")

                chain.forEachIndexed { index, certificate ->
                    log("scope=$scopeLabel run=$run certificate[$index]" +
                        " subject=${certificate.subjectX500Principal.name}" +
                        " issuer=${certificate.issuerX500Principal.name}" +
                        " basicConstraints=${certificate.basicConstraints}" +
                        " keyUsage=${certificate.keyUsage?.contentToString()}" +
                        " selfIssued=${certificate.subjectX500Principal == certificate.issuerX500Principal}" +
                        " attestation17=${certificate.getExtensionValue(ATTESTATION_OID) != null}" +
                        " provisioning30=${certificate.getExtensionValue(PROVISIONING_OID) != null}")
                }

                val subject = assessStrongBoxIntermediateSubject(chain)
                val validation = chainVerifier.inspect(snapshot)
                val failures = listOfNotNull(subject.hardFailure,
                    validation.detail.takeIf { validation.status == CertificateValidationStatus.INVALID })
                val hardFailure = failures.takeIf { it.isNotEmpty() }?.joinToString(" ")
                val warnings = listOfNotNull(subject.warning,
                    validation.detail.takeIf { validation.status == CertificateValidationStatus.INCONCLUSIVE })
                val warning = warnings.takeIf { it.isNotEmpty() }?.joinToString(" ")
                log("scope=$scopeLabel run=$run chainValidation=${validation.status} hardFailure=$hardFailure warning=$warning")

                assertTrue("No complete StrongBox chain: scope=$scopeLabel run=$run error=$error",
                    chain.size >= 2)
                assertTrue("StrongBox challenge was not verified: scope=$scopeLabel run=$run error=$error",
                    challengeVerified)
                assertEquals("StrongBox request returned another tier: scope=$scopeLabel run=$run",
                    TeeTier.STRONGBOX, tier)
                val publicKeyHash = MessageDigest.getInstance("SHA-256")
                    .digest(chain.first().publicKey.encoded)
                    .joinToString("") { byte -> "%02x".format(byte.toInt() and 0xff) }
                assertTrue("StrongBox collector reused a public key across runs",
                    seenPublicKeys.add(publicKeyHash))
                expectedFailure?.let { expected ->
                    assertEquals("Unexpected chain assessment: scope=$scopeLabel run=$run" +
                        " hardFailure=$hardFailure warning=$warning", expected, hardFailure != null)
                }
            } finally {
                // Observe cleanup without deleting unrelated or concurrently created app keys.
                val aliasesAfter = collectorAliases(keyStore)
                val added = aliasesAfter - aliasesBefore
                log("scope=$scopeLabel run=$run collectorAliasesBefore=${aliasesBefore.size}" +
                    " collectorAliasesAfter=${aliasesAfter.size} newAliasesRemaining=${added.size}")
                assertTrue("StrongBox collector left ${added.size} new key aliases behind",
                    added.isEmpty())
            }
        }
    }

    private fun collectorAliases(keyStore: KeyStore): Set<String> =
        keyStore.aliases().toList().filter { it.startsWith("duckdetector_attest_") }.toSet()

    private fun log(message: String) {
        message.chunked(2800).forEach { part -> Log.i(TAG, part) }
    }

    private companion object {
        const val TAG = "DuckStrongBoxChain"
        const val ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"
        const val PROVISIONING_OID = "1.3.6.1.4.1.11129.2.1.30"
    }
}
