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

package com.eltavine.duckdetector.features.tee.domain.copy

/** Display names of the individual KeyMint crypto capability checks. */
enum class TeeCryptoCheckCopyKey : TeeCopyKey {
    CRYPTO_HMAC_SHA256,
    CRYPTO_SINGLE_USE_EC,
    CRYPTO_ECDH_P256,
    CRYPTO_RSA_PSS_SHA256,
    CRYPTO_AES_CBC_CTR_AUTH,
    CRYPTO_AES_CBC_PADDING_AUTH,
    CRYPTO_EC_SHA512_AUTH,
    CRYPTO_RSA_PSS_SHA512_AUTH,
    CRYPTO_RSA_PSS_PKCS1_AUTH,
    CRYPTO_RSA_OAEP_PKCS1_AUTH,
    CRYPTO_RSA_PKCS1_OAEP_AUTH,
    CRYPTO_RSA_OAEP_MGF1,
    CRYPTO_RSA_OAEP_MGF1_AUTH,
    CRYPTO_RSA_OAEP_SHA256,
    CRYPTO_RSA_OAEP_SHA1_AUTH,
    CRYPTO_EC_NONE_AUTH,
    CRYPTO_RSA_PKCS1_SHA1_AUTH,
    CRYPTO_RSA_PKCS1_PSS_AUTH,
}
