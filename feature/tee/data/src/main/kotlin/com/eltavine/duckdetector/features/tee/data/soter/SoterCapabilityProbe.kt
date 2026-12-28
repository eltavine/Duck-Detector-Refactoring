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

package com.eltavine.duckdetector.features.tee.data.soter

import android.content.Context
import android.os.Process
import com.eltavine.duckdetector.capability.systemproperties.data.SystemPropertyReadUtils
import com.eltavine.duckdetector.core.platform.PlatformFailureName
import com.eltavine.duckdetector.features.tee.domain.TeeSoterState
import com.tencent.soter.core.model.ConstantsSoter
import com.tencent.soter.core.model.SoterPubKeyModel
import java.util.UUID

class SoterCapabilityProbe internal constructor(
    private val client: SoterClient,
    private val environmentInspector: SoterEnvironmentInspector = SoterEnvironmentInspector {
        SoterEnvironmentSnapshot()
    },
    private val damageEvaluator: SoterDamageEvaluator = SoterDamageEvaluator(),
    private val abuseAnalyzer: SoterAbuseAnalyzer = SoterAbuseAnalyzer(),
    private val currentUid: () -> Int = Process::myUid,
    private val soterHalStates: () -> Map<String, String> = {
        SystemPropertyReadUtils().collectByPrefix(INIT_SERVICE_PROPERTY_PREFIX)
            .filterKeys { propertyName -> propertyName.contains(SOTER_SERVICE_NAME, ignoreCase = true) }
    },
) {

    constructor(
        context: Context,
        damageEvaluator: SoterDamageEvaluator = SoterDamageEvaluator(),
    ) : this(
        AndroidSoterClient(context.applicationContext),
        AndroidSoterEnvironmentInspector(context.applicationContext),
        damageEvaluator,
    )

    fun inspect(): TeeSoterState = synchronized(probeLock) {
        val result = runProbe()
        damageEvaluator.evaluate(
            serviceReachable = result.initServiceOk,
            keyPrepared = result.keyPrepareOk,
            signSessionAvailable = result.signSessionOk,
            errorMessage = result.uiSummary,
            abnormalEnvironment = result.abnormalEnvironment,
            environmentCheckFailure = result.environmentCheckFailure,
            anomalies = abuseAnalyzer.analyze(result.keys, result.service),
            preparationUnavailable = result.preparationUnavailable,
            cleanupUnavailable = result.cleanupUnavailable,
        )
    }

    private fun runProbe(): ProbeResult {
        // Keep UUID uniqueness without a long alias that may exceed vendor TA limits.
        val testAlias = UUID.randomUUID().toString().replace("-", "")
        val environmentResult = runCatching { environmentInspector.inspect() }
        val environment = environmentResult.getOrNull()
        val environmentCheckFailure = environmentResult.exceptionOrNull()?.let { PlatformFailureName.of(it) }
        val requestedUid = currentUid()

        var nativeSupport = false
        var coreType = 0
        var trebleConnected = false
        var authAttempted = false
        var preparationUnavailable = false
        var askResetRequested = false
        var keyPrepareOk = false
        var signSessionOk = false
        var halStatesBeforePrepare: Map<String, String> = emptyMap()
        var halStatesAfterSigning: Map<String, String> = emptyMap()
        val keyEvidence = mutableListOf<SoterKeyEvidence>()
        var summary = "Soter probe did not complete."

        try {
            // SoterCoreTreble sends this static uid with every ISoterService call and leaves it at 0,
            // a key slot shared by every app that never sets it. The TA writes it into each blob.
            client.setTrebleUid(requestedUid)
            client.tryToInitSoterBeforeTreble()
            client.tryToInitSoterTreble()
            client.setUp()

            nativeSupport = runCatching { client.isNativeSupportSoter() }.getOrDefault(false)
            coreType = runCatching { client.getSoterCoreType() }.getOrDefault(0)
            trebleConnected = runCatching { client.isTrebleServiceConnected() }.getOrDefault(false)
            summary = "service nativeSupport=$nativeSupport, coreType=$coreType, trebleConnected=$trebleConnected"
        } catch (throwable: Throwable) {
            summary = "init failed with ${PlatformFailureName.of(throwable)}"
        }

        try {
            val fpHw = client.isSupportFingerprint()
            val fpEnrolled = client.isSystemHasFingerprint()
            val faceHw = client.isSupportBiometric(ConstantsSoter.FACEID_AUTH)
            val faceEnrolled = client.isSystemHasBiometric(ConstantsSoter.FACEID_AUTH)
            summary += ", biometric fpHw=$fpHw, fpEnrolled=$fpEnrolled, faceHw=$faceHw, faceEnrolled=$faceEnrolled"
        } catch (throwable: Throwable) {
            summary += ", biometric=${PlatformFailureName.of(throwable)}"
        }

        if (nativeSupport && trebleConnected) {
            try {
                halStatesBeforePrepare = runCatching { soterHalStates() }.getOrDefault(emptyMap())
                val prepareState = prepareKeyLikeWechat(testAlias)
                authAttempted = prepareState.authAttempted
                askResetRequested = prepareState.askResetRequested
                preparationUnavailable = prepareState.existenceUnavailable
                keyEvidence += keyEvidence(prepareState)
                keyPrepareOk = prepareState.keyPrepareOk
                summary += ", keyPrep askQuery=${prepareState.askExists}, provisionAttempted=${prepareState.provisionAttempted}, provisionResult=${prepareState.provisionResult}, askResetRequested=${prepareState.askResetRequested}, askResetResult=${prepareState.askResetResult}, ask=${prepareState.askOk}, askModel=${prepareState.askModelPresent}, auth=${prepareState.authOk}, hasAuth=${prepareState.authPresent}, authQuery=${prepareState.authExists}, authModel=${prepareState.authModelPresent}, retries=${prepareState.retryCount}, finalErr=${prepareState.finalErrCode}: ${prepareState.finalErrMsg}"
            } catch (throwable: Throwable) {
                preparationUnavailable = true
                summary += ", keyPrep=${PlatformFailureName.of(throwable)}"
            }
        } else {
            summary += ", keyPrep=skipped"
        }

        if (keyPrepareOk) {
            try {
                val challenge = "$TEST_CHALLENGE_PREFIX${System.currentTimeMillis()}"
                val sessionResult = client.initSigh(testAlias, challenge)
                signSessionOk =
                    sessionResult != null && sessionResult.resultCode == 0 && sessionResult.session != 0L
                val sessionId = sessionResult?.session ?: -1L
                summary += ", signing resultCode=${sessionResult?.resultCode ?: -1}, session=$sessionId"
            } catch (throwable: Throwable) {
                summary += ", signing=${PlatformFailureName.of(throwable)}"
            }
        } else {
            summary += ", signing=skipped"
        }
        if (signSessionOk) {
            halStatesAfterSigning = runCatching { soterHalStates() }.getOrDefault(emptyMap())
        }

        var removeAuthOk = false
        var cleanupDetail = "not attempted"
        try {
            if (authAttempted) {
                val removeAuthResult = client.removeAuthKey(testAlias, false)
                removeAuthOk = removeAuthResult != null && removeAuthResult.isSuccess()
                cleanupDetail = "code=${removeAuthResult?.errCode}, message=${removeAuthResult?.errMsg}"
            }
        } catch (throwable: Throwable) {
            cleanupDetail = PlatformFailureName.of(throwable)
        }
        // SDK removeAppGlobalSecureKey delegates to removeAllAuthKey(uid).
        // Routine cleanup remains alias-scoped; recovery is restricted to the standalone UID.
        val cleanupUnavailable = authAttempted && !removeAuthOk
        summary += ", cleanup authAttempted=$authAttempted, removeAuth=$removeAuthOk ($cleanupDetail), ${if (askResetRequested) "ASK reset requested" else "ASK preserved"}"

        val initServiceOk = nativeSupport && trebleConnected
        return ProbeResult(
            initServiceOk = initServiceOk,
            preparationUnavailable = preparationUnavailable,
            cleanupUnavailable = cleanupUnavailable,
            keyPrepareOk = keyPrepareOk,
            signSessionOk = signSessionOk,
            abnormalEnvironment = environment?.abnormalEnvironment == true,
            environmentCheckFailure = environmentCheckFailure,
            keys = keyEvidence,
            // An on-demand HAL reads stopped until the first call starts it, so only a HAL that is
            // stopped both before the calls and after the signing session opened cannot have answered.
            service = SoterServiceEvidence(
                requestedUid = requestedUid,
                vendorHalStoppedWhileServing = signSessionOk &&
                    halStatesBeforePrepare.values.all { it.equals(VENDOR_HAL_STOPPED, ignoreCase = true) } &&
                    halStatesAfterSigning.values.all { it.equals(VENDOR_HAL_STOPPED, ignoreCase = true) } &&
                    halStatesBeforePrepare.isNotEmpty() &&
                    halStatesAfterSigning.isNotEmpty(),
            ),
            uiSummary = summary,
        )
    }

    private fun keyEvidence(state: PrepareState): List<SoterKeyEvidence> = buildList {
        addAll(state.askEvidence.distinct())
        state.authModel?.let { add(SoterKeyEvidence(SoterKeyRole.AUTH_KEY, it.rawJson, it.signature)) }
    }

    private fun prepareKeyLikeWechat(testAlias: String): PrepareState {
        val state = PrepareState()
        var provisionAttempted = false
        var lastErrCode = 0
        var lastErrMsg = "ok"

        repeat(MAX_WECHAT_PREPARE_RETRY) { attempt ->
            state.retryCount = attempt
            // Restore the old second-attempt recovery only for a previously readable ASK.
            if (attempt == 1 && state.askOk && state.askModelPresent && state.authAttempted && !state.authOk) {
                state.askResetRequested = true
                state.askResetResult = runCatching { client.resetAskForRetry() }.getOrNull()
                if (state.askResetResult == true) provisionAttempted = false
            }
            // Read the SDK's actual service reply; retain public model evidence
            // independently even if existence cannot be established.
            var askExists = runCatching { client.hasAppGlobalSecureKey() }.getOrNull()
            var askModel = runCatching { client.getAppGlobalSecureKeyModel() }.getOrNull()
            if (askExists == false && askModel == null && !provisionAttempted) {
                provisionAttempted = true
                state.provisionAttempted = true
                val provisioned = runCatching { client.provisionAbsentAsk() }.getOrNull()
                state.provisionResult = provisioned
                if (provisioned == true) {
                    askExists = runCatching { client.hasAppGlobalSecureKey() }.getOrNull()
                    askModel = runCatching { client.getAppGlobalSecureKeyModel() }.getOrNull()
                }
            }
            state.askExists = askExists
            state.askOk = askExists == true
            askModel?.let { state.askEvidence.add(SoterKeyEvidence(SoterKeyRole.ASK, it.rawJson, it.signature)) }
            state.askModel = askModel
            state.askModelPresent = askModel != null
            if (askExists != true || askModel == null) {
                state.existenceUnavailable = true
                state.finalErrCode = if (askExists == true) ASK_MODEL_MISSING else UNKNOWN_RESULT_CODE
                state.finalErrMsg = when (askExists) {
                    null -> "ASK existence query unavailable"
                    false -> "ASK absent; standalone provisioning unavailable or failed"
                    true -> "ASK model unavailable"
                }
                return state
            }

            state.authAttempted = true
            val authResult = runCatching { client.generateAuthKey(testAlias) }.getOrNull()
            state.authOk = authResult?.isSuccess() == true
            if (!state.authOk) {
                lastErrCode = authResult?.errCode ?: UNKNOWN_RESULT_CODE
                lastErrMsg = authResult?.errMsg ?: "AuthKey generate result null"
                return@repeat
            }

            val authExists = runCatching { client.hasAuthKey(testAlias) }.getOrNull()
            state.authExists = authExists
            state.authPresent = authExists == true
            val authModel = runCatching { client.getAuthKeyModel(testAlias) }.getOrNull()
            state.authModel = authModel
            state.authModelPresent = authModel != null
            if (!state.authPresent || !state.authModelPresent) {
                state.existenceUnavailable = authExists == null || (authExists == true && !state.authModelPresent)
                state.finalErrCode = AUTH_MODEL_MISSING
                state.finalErrMsg = "AuthKey existence or model unavailable after generation"
                return state
            }

            state.keyPrepareOk = true
            state.finalErrCode = 0
            state.finalErrMsg = "ok"
            return state
        }

        state.finalErrCode = lastErrCode
        state.finalErrMsg = lastErrMsg
        return state
    }

    private class PrepareState(
        var authAttempted: Boolean = false,
        var askExists: Boolean? = null,
        var authExists: Boolean? = null,
        var provisionAttempted: Boolean = false,
        var askResetRequested: Boolean = false,
        var askResetResult: Boolean? = null,
        val askEvidence: MutableList<SoterKeyEvidence> = mutableListOf(),
        var provisionResult: Boolean? = null,
        var existenceUnavailable: Boolean = false,
        var askOk: Boolean = false,
        var askModelPresent: Boolean = false,
        var authOk: Boolean = false,
        var authPresent: Boolean = false,
        var authModelPresent: Boolean = false,
        var askModel: SoterPubKeyModel? = null,
        var authModel: SoterPubKeyModel? = null,
        var keyPrepareOk: Boolean = false,
        var retryCount: Int = 0,
        var finalErrCode: Int = 0,
        var finalErrMsg: String = "ok",
    )

    private class ProbeResult(
        val initServiceOk: Boolean,
        val preparationUnavailable: Boolean,
        val cleanupUnavailable: Boolean,
        val keyPrepareOk: Boolean,
        val signSessionOk: Boolean,
        val abnormalEnvironment: Boolean,
        val environmentCheckFailure: String?,
        val keys: List<SoterKeyEvidence>,
        val service: SoterServiceEvidence,
        val uiSummary: String,
    )

    companion object {
        private val probeLock = Any()
        private const val TEST_CHALLENGE_PREFIX = "duckdetector_probe_"
        private const val MAX_WECHAT_PREPARE_RETRY = 3
        private const val UNKNOWN_RESULT_CODE = -999
        private const val ASK_MODEL_MISSING = 1003
        private const val AUTH_MODEL_MISSING = 1006
        private const val INIT_SERVICE_PROPERTY_PREFIX = "init.svc."
        private const val SOTER_SERVICE_NAME = "soter"
        private const val VENDOR_HAL_STOPPED = "stopped"
    }
}
