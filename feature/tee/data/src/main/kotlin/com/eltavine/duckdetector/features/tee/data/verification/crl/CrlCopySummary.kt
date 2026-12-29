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

package com.eltavine.duckdetector.features.tee.data.verification.crl

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeNetworkCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeNetworkPluralCopyKey
import java.io.IOException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLException
import org.json.JSONException

/**
 * Typed summaries for revocation network failures and match verdicts. The canonical English
 * summary/detail strings stay alongside them because export text and diagnostics still consume
 * them; no visible copy is derived by parsing those strings.
 */
internal fun classifyFailure(throwable: Throwable): CrlFailure {
    return when (throwable) {
        is SocketTimeoutException -> CrlFailure(
            summary = "CRL refresh timed out.",
            detail = "Google's revocation feed did not respond within ${NETWORK_TIMEOUT_MS / 1000}s.",
            summaryCopy = DomainCopyText.Message(TeeNetworkCopyKey.FAILURE_TIMEOUT),
        )

        is UnknownHostException -> CrlFailure(
            summary = "CRL host lookup failed.",
            detail = throwable.message ?: "The revocation host could not be resolved.",
            summaryCopy = DomainCopyText.Message(TeeNetworkCopyKey.FAILURE_HOST),
        )

        is HttpStatusException -> CrlFailure(
            summary = "CRL server returned HTTP ${throwable.statusCode}.",
            detail = throwable.responseSnippet ?: throwable.statusMessage,
            summaryCopy = DomainCopyText.Message(
                TeeNetworkCopyKey.FAILURE_HTTP,
                listOf(DomainCopyArg.Count(throwable.statusCode.toLong())),
            ),
        )

        is JSONException -> CrlFailure(
            summary = "CRL response could not be parsed.",
            detail = throwable.message,
            summaryCopy = DomainCopyText.Message(TeeNetworkCopyKey.FAILURE_PARSE),
        )

        is SSLException -> CrlFailure(
            summary = "CRL TLS handshake failed.",
            detail = throwable.message,
            summaryCopy = DomainCopyText.Message(TeeNetworkCopyKey.FAILURE_TLS),
        )

        is IOException -> CrlFailure(
            summary = "CRL connection failed.",
            detail = throwable.message,
            summaryCopy = DomainCopyText.Message(TeeNetworkCopyKey.FAILURE_CONNECTION),
        )

        else -> CrlFailure(
            summary = "CRL refresh failed.",
            detail = throwable.message,
            summaryCopy = DomainCopyText.Message(TeeNetworkCopyKey.FAILURE_OTHER),
        )
    }
}

internal fun classifyEmbeddedFailure(throwable: Throwable): CrlFailure {
    return when (throwable) {
        is JSONException -> CrlFailure(
            summary = "Built-in CRL snapshot could not be parsed.",
            detail = throwable.message,
            summaryCopy = DomainCopyText.Message(TeeNetworkCopyKey.EMBEDDED_PARSE_FAILED),
        )

        is IOException -> CrlFailure(
            summary = "Built-in CRL snapshot could not be loaded.",
            detail = throwable.message,
            summaryCopy = DomainCopyText.Message(TeeNetworkCopyKey.EMBEDDED_LOAD_FAILED),
        )

        else -> CrlFailure(
            summary = "Built-in CRL snapshot failed.",
            detail = throwable.message,
            summaryCopy = DomainCopyText.Message(TeeNetworkCopyKey.EMBEDDED_FAILED),
        )
    }
}

internal fun buildRevocationSummaryCopy(
    baseSummary: TeeText,
    revokedCount: Int,
): TeeText {
    val verdict = if (revokedCount == 0) {
        DomainCopyText.Message(TeeNetworkCopyKey.REVOCATION_NOT_IN_FEED)
    } else {
        DomainCopyText.Plural(
            TeeNetworkPluralCopyKey.REVOCATION_REVOKED,
            revokedCount.toLong(),
            listOf(DomainCopyArg.Count(revokedCount.toLong())),
        )
    }
    return DomainCopyText.Message(
        TeeNetworkCopyKey.SUMMARY_WITH_VERDICT,
        listOf(DomainCopyArg.Nested(baseSummary), DomainCopyArg.Nested(verdict)),
    )
}

private const val NETWORK_TIMEOUT_MS = 5_000
