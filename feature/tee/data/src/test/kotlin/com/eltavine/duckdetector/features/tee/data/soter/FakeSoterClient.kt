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

import com.tencent.soter.core.model.SoterCoreResult
import com.tencent.soter.core.model.SoterPubKeyModel
import com.tencent.soter.soterserver.SoterSessionResult

internal class FakeSoterClient(
    private val nativeSupport: Boolean,
    private val coreType: Int,
    private val trebleConnected: Boolean,
    private var hasAsk: Boolean = false,
    private val askQueryFails: Boolean = false,
    private val provisionAllowed: Boolean = false,
    private val resetAllowed: Boolean = false,
    private var authFailuresBeforeSuccess: Int = 0,
    private val askModelJson: String? = null,
    private val authGenerateSuccess: Boolean = false,
    private val hasAuth: Boolean = false,
    private val authModelJson: String? = null,
    private val sessionResult: SoterSessionResult? = null,
) : SoterClient {

    var provisionCalls = 0
    var resetCalls = 0
    var initTrebleCalled = false
    var initSighCalled = false
    var removeAuthCalled = false
    var autoDeleteAskRequested = false
    var trebleUid: Int? = null
    var trebleUidSetBeforeInit = false
    val authAliases = mutableListOf<String>()

    override fun setTrebleUid(uid: Int) {
        trebleUid = uid
        trebleUidSetBeforeInit = !initTrebleCalled
    }

    override fun tryToInitSoterBeforeTreble() = Unit

    override fun tryToInitSoterTreble() {
        initTrebleCalled = true
    }

    override fun setUp() = Unit

    override fun isNativeSupportSoter(): Boolean = nativeSupport

    override fun getSoterCoreType(): Int = coreType

    override fun isTrebleServiceConnected(): Boolean = trebleConnected

    override fun isSupportFingerprint(): Boolean = false

    override fun isSystemHasFingerprint(): Boolean = false

    override fun isSupportBiometric(biometricType: Int): Boolean = false

    override fun isSystemHasBiometric(biometricType: Int): Boolean = false

    override fun hasAppGlobalSecureKey(): Boolean {
        check(!askQueryFails) { "ASK query failed" }
        return hasAsk
    }

    override fun provisionAbsentAsk(): Boolean? {
        provisionCalls++
        if (!provisionAllowed) return null
        hasAsk = true
        return true
    }

    override fun resetAskForRetry(): Boolean? {
        resetCalls++
        if (!resetAllowed) return null
        hasAsk = false
        return true
    }

    override fun getAppGlobalSecureKeyModel(): SoterPubKeyModel? =
        askModelJson?.takeIf { hasAsk }?.let { SoterPubKeyModel(it, "") }

    override fun generateAuthKey(alias: String): SoterCoreResult? {
        authAliases += alias
        return if (authFailuresBeforeSuccess > 0) {
            authFailuresBeforeSuccess--
            SoterCoreResult(6, "auth failed")
        } else if (authGenerateSuccess) SoterCoreResult(0) else SoterCoreResult(6, "auth failed")
    }

    override fun hasAuthKey(alias: String): Boolean {
        authAliases += alias
        return hasAuth
    }

    override fun getAuthKeyModel(alias: String): SoterPubKeyModel? {
        authAliases += alias
        return authModelJson?.let { SoterPubKeyModel(it, "") }
    }

    override fun initSigh(alias: String, challenge: String): SoterSessionResult? {
        authAliases += alias
        initSighCalled = true
        return sessionResult
    }

    override fun removeAuthKey(alias: String, autoDeleteAsk: Boolean): SoterCoreResult? {
        authAliases += alias
        removeAuthCalled = true
        autoDeleteAskRequested = autoDeleteAsk
        return SoterCoreResult(0)
    }
}
