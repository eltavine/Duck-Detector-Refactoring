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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.domain.copy.TeeCryptoCheckCopyKey

internal fun keyMintCryptoChecks(artifacts: TeeScanArtifacts): List<KeyMintCryptoCheck> {
    val crypto = artifacts.keyMintCapability.crypto
    return listOf(
        KeyMintCryptoCheck("HMAC-SHA256", TeeCryptoCheckCopyKey.CRYPTO_HMAC_SHA256, true, crypto.hmacSha256Ok, crypto.hmacSha256Detail),
        KeyMintCryptoCheck("Single-use EC", TeeCryptoCheckCopyKey.CRYPTO_SINGLE_USE_EC, crypto.limitedUseEcExecuted, crypto.limitedUseEcOk, crypto.limitedUseEcDetail),
        KeyMintCryptoCheck("ECDH P-256", TeeCryptoCheckCopyKey.CRYPTO_ECDH_P256, crypto.ecdhP256Executed, crypto.ecdhP256Ok, crypto.ecdhP256Detail),
        KeyMintCryptoCheck("RSA-PSS SHA-256", TeeCryptoCheckCopyKey.CRYPTO_RSA_PSS_SHA256, true, crypto.rsaPssSha256Ok, crypto.rsaPssSha256Detail),
        KeyMintCryptoCheck("AES-CBC/CTR auth", TeeCryptoCheckCopyKey.CRYPTO_AES_CBC_CTR_AUTH, crypto.aesCbcCtrExecuted, crypto.aesCbcCtrOk, crypto.aesCbcCtrDetail),
        KeyMintCryptoCheck("AES-CBC padding auth", TeeCryptoCheckCopyKey.CRYPTO_AES_CBC_PADDING_AUTH, crypto.aesCbcNoPaddingExecuted, crypto.aesCbcNoPaddingOk, crypto.aesCbcNoPaddingDetail),
        KeyMintCryptoCheck("EC SHA-512 auth", TeeCryptoCheckCopyKey.CRYPTO_EC_SHA512_AUTH, crypto.ecSha512Executed, crypto.ecSha512Ok, crypto.ecSha512Detail),
        KeyMintCryptoCheck("RSA-PSS SHA-512 auth", TeeCryptoCheckCopyKey.CRYPTO_RSA_PSS_SHA512_AUTH, crypto.rsaPssSha512Executed, crypto.rsaPssSha512Ok, crypto.rsaPssSha512Detail),
        KeyMintCryptoCheck("RSA-PSS PKCS#1 auth", TeeCryptoCheckCopyKey.CRYPTO_RSA_PSS_PKCS1_AUTH, crypto.rsaPssPkcs1Executed, crypto.rsaPssPkcs1Ok, crypto.rsaPssPkcs1Detail),
        KeyMintCryptoCheck("RSA OAEP/PKCS#1 auth", TeeCryptoCheckCopyKey.CRYPTO_RSA_OAEP_PKCS1_AUTH, crypto.rsaOaepPkcs1Executed, crypto.rsaOaepPkcs1Ok, crypto.rsaOaepPkcs1Detail),
        KeyMintCryptoCheck("RSA PKCS#1/OAEP auth", TeeCryptoCheckCopyKey.CRYPTO_RSA_PKCS1_OAEP_AUTH, crypto.rsaPkcs1OaepExecuted, crypto.rsaPkcs1OaepOk, crypto.rsaPkcs1OaepDetail),
        KeyMintCryptoCheck("RSA-OAEP MGF1", TeeCryptoCheckCopyKey.CRYPTO_RSA_OAEP_MGF1, crypto.rsaOaepMgf1Executed, crypto.rsaOaepMgf1Ok, crypto.rsaOaepMgf1Detail),
        KeyMintCryptoCheck("RSA-OAEP MGF1 auth", TeeCryptoCheckCopyKey.CRYPTO_RSA_OAEP_MGF1_AUTH, crypto.rsaOaepMgf1Sha1Executed, crypto.rsaOaepMgf1Sha1Ok, crypto.rsaOaepMgf1Sha1Detail),
        KeyMintCryptoCheck("RSA-OAEP SHA-256", TeeCryptoCheckCopyKey.CRYPTO_RSA_OAEP_SHA256, crypto.rsaOaepSha256Executed, crypto.rsaOaepSha256Ok, crypto.rsaOaepSha256Detail),
        KeyMintCryptoCheck("RSA-OAEP SHA-1 auth", TeeCryptoCheckCopyKey.CRYPTO_RSA_OAEP_SHA1_AUTH, crypto.rsaOaepSha1Executed, crypto.rsaOaepSha1Ok, crypto.rsaOaepSha1Detail),
        KeyMintCryptoCheck("EC NONE auth", TeeCryptoCheckCopyKey.CRYPTO_EC_NONE_AUTH, crypto.ecNoneExecuted, crypto.ecNoneOk, crypto.ecNoneDetail),
        KeyMintCryptoCheck("RSA PKCS#1 SHA-1 auth", TeeCryptoCheckCopyKey.CRYPTO_RSA_PKCS1_SHA1_AUTH, crypto.rsaPkcs1Sha1Executed, crypto.rsaPkcs1Sha1Ok, crypto.rsaPkcs1Sha1Detail),
        KeyMintCryptoCheck("RSA PKCS#1/PSS auth", TeeCryptoCheckCopyKey.CRYPTO_RSA_PKCS1_PSS_AUTH, crypto.rsaPkcs1PssExecuted, crypto.rsaPkcs1PssOk, crypto.rsaPkcs1PssDetail),
    )
}

internal data class KeyMintCryptoCheck(
    val name: String,
    val nameKey: TeeCryptoCheckCopyKey,
    val executed: Boolean,
    val ok: Boolean,
    val detail: String,
)
