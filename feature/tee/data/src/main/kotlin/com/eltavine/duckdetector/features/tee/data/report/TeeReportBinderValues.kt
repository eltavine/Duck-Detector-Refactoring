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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.data.verification.keystore.CertificateComparison

internal fun binderChainConsistencyValue(artifacts: TeeScanArtifacts): String {
    val result = artifacts.binderChainConsistency
    val status = when {
        result.hookInstallFailed -> "Hook installation failed (4545)"
        !result.executed -> "Skipped"
        !result.hookInstalled -> "Hook bootstrap failed"
        result.suspiciousLeafIssuerSpki -> "Leaf SPKI matched issuer SPKI"
        result.repeatedLifecycleContradiction -> "Generation returned success but alias absent"
        result.aliasMissingBeforeDelete -> "Alias missing before deletion"
        result.deleteVerificationUnavailable -> "Alias deletion verification unavailable"
        !result.deleteEntryRemovedAlias -> "deleteEntry left alias present"
        result.generateComparison == CertificateComparison.MISMATCH -> "generateKey certificate material differed from getKeyEntry"
        result.javaComparison == CertificateComparison.MISMATCH -> "Java and Binder chains diverged"
        result.nativeTestFailureReasons.isNotEmpty() -> result.nativeTestFailureReasons.joinToString("; ")
        result.activeProbeRepeated && !result.activeProbeSecondCycleSucceeded -> "Repeated active probe failed"
        !result.coverageComplete -> "Partial coverage"
        else -> "Java and binder chains aligned"
    }
    val detail = result.detail.takeIf { it.isNotBlank() } ?: return status
    return "$status • $detail"
}

internal fun binderHookBootstrapValue(artifacts: TeeScanArtifacts): String {
    val result = artifacts.binderHookBootstrap
    return when {
        !result.executed -> "Skipped"
        result.hookInstalled -> "Hook installed"
        else -> "Hook bootstrap failed (4545)"
    }
}

internal fun legacyKeystorePathValue(artifacts: TeeScanArtifacts): String {
    val result = artifacts.legacyKeystorePath
    return when {
        result.privateBinderChainMismatch -> "Private Keystore1 Binder chain diverged"
        result.hookLeafMissing -> "No USRCERT/CACERT leaf captured after successful key generation"
        result.executionFailed -> "Legacy Keystore1 lifecycle failed"
        result.hookInstallFailed -> "Hook installation failed (4545)"
        !result.executed -> "Skipped"
        !result.hookInstalled -> "Hook unavailable"
        result.suspiciousLeafIssuerSpki -> "Leaf SPKI matched issuer SPKI"
        result.certificateChainTooShort -> "NativeTest issuer certificate missing from generated chain"
        !result.legacyMaterialAvailable && !result.privateBinderAvailable -> "Keystore1 certificate material missing"
        result.chainMatches -> "Legacy path aligned"
        result.userCertCaptured || result.caCertCaptured -> "Legacy path captured but diverged"
        else -> "Legacy path unavailable"
    }
}

internal fun binderPatchModeValue(artifacts: TeeScanArtifacts): String {
    val result = artifacts.binderPatchMode
    return when {
        result.hookInstallFailed -> "Hook installation failed (4545)"
        !result.executed -> "Skipped"
        !result.hookInstalled -> "Hook unavailable"
        result.leafDiffers -> "Leaf differed between generateKey and getKeyEntry"
        result.chainDiffers -> "Chain differed between generateKey and getKeyEntry"
        result.generateMaterialAvailable && result.keyEntryMaterialAvailable -> "generateKey/getKeyEntry aligned"
        else -> "Capture unavailable"
    }
}
