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

package com.eltavine.duckdetector.features.adbruntime.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.adbruntime.domain.AdbFindingKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbFindingSeverity
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsServiceKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolEndpoint
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolResponseKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeFinding
import org.junit.Assert.assertEquals
import org.junit.Test

class AdbRuntimeSignalCopyMapperTest {

    @Test
    fun `protocol finding with endpoint nests typed labels and preserves raw endpoint`() {
        AdbMdnsServiceKind.entries.forEach { serviceKind ->
            AdbProtocolResponseKind.entries.forEach { responseKind ->
                val endpoint = AdbProtocolEndpoint(
                    serviceKind = serviceKind,
                    address = "fd00::7",
                    port = 37123,
                    responseKind = responseKind,
                )
                val row = AdbRuntimeSignalCopyMapper.mapFinding(finding(AdbFindingKind.INIT_STOPPED_WITH_ADB_PROTOCOL, endpoint))
                assertMessage(row.label, AdbRuntimeCopyKey.LABEL_FINDING_PROTOCOL)
                assertMessage(row.value, AdbRuntimeCopyKey.VALUE_CONTRADICTION)
                assertStatus(row.status, DetectorStatus.danger())
                val detail = row.detail.single()
                assertEquals(
                    UiText.Message(
                        AdbRuntimeCopyKey.DETAIL_FINDING_PROTOCOL_ENDPOINT,
                        listOf(
                            TextArg.Nested(UiText.Message(expectedServiceKey(serviceKind))),
                            TextArg.Literal("fd00::7:37123"),
                            TextArg.Nested(UiText.Message(expectedResponseKey(responseKind))),
                        ),
                    ),
                    detail,
                )
            }
        }
    }

    @Test
    fun `protocol finding without endpoint uses fixed detail`() {
        val row = AdbRuntimeSignalCopyMapper.mapFinding(finding(AdbFindingKind.INIT_STOPPED_WITH_ADB_PROTOCOL))
        assertMessage(row.label, AdbRuntimeCopyKey.LABEL_FINDING_PROTOCOL)
        assertMessage(row.value, AdbRuntimeCopyKey.VALUE_CONTRADICTION)
        assertStatus(row.status, DetectorStatus.danger())
        assertEquals(listOf(UiText.Message(AdbRuntimeCopyKey.DETAIL_FINDING_PROTOCOL_UNCONFIRMED)), row.detail)
    }

    @Test
    fun `init socket finding uses typed label value and detail`() {
        val row = AdbRuntimeSignalCopyMapper.mapFinding(finding(AdbFindingKind.INIT_STOPPED_WITH_ADB_INIT_SOCKET))
        assertMessage(row.label, AdbRuntimeCopyKey.LABEL_FINDING_INIT_SOCKET)
        assertMessage(row.value, AdbRuntimeCopyKey.VALUE_CONTRADICTION)
        assertStatus(row.status, DetectorStatus.danger())
        assertEquals(listOf(UiText.Message(AdbRuntimeCopyKey.DETAIL_FINDING_INIT_SOCKET)), row.detail)
    }

    @Test
    fun `jdwp finding uses typed label value and detail`() {
        val row = AdbRuntimeSignalCopyMapper.mapFinding(finding(AdbFindingKind.INIT_STOPPED_WITH_ADB_JDWP_SOCKET))
        assertMessage(row.label, AdbRuntimeCopyKey.LABEL_FINDING_JDWP)
        assertMessage(row.value, AdbRuntimeCopyKey.VALUE_CONTRADICTION)
        assertStatus(row.status, DetectorStatus.danger())
        assertEquals(listOf(UiText.Message(AdbRuntimeCopyKey.DETAIL_FINDING_JDWP_SOCKET)), row.detail)
    }

    @Test
    fun `map preserves every finding order`() {
        val findings = listOf(
            finding(AdbFindingKind.INIT_STOPPED_WITH_ADB_JDWP_SOCKET),
            finding(AdbFindingKind.INIT_STOPPED_WITH_ADB_PROTOCOL),
            finding(AdbFindingKind.INIT_STOPPED_WITH_ADB_INIT_SOCKET),
        )
        val rows = AdbRuntimeSignalCopyMapper.map(findings)
        assertEquals(
            listOf(
                AdbRuntimeCopyKey.LABEL_FINDING_JDWP,
                AdbRuntimeCopyKey.LABEL_FINDING_PROTOCOL,
                AdbRuntimeCopyKey.LABEL_FINDING_INIT_SOCKET,
            ),
            rows.map { it.label.messageKey() },
        )
    }

    private fun finding(kind: AdbFindingKind, endpoint: AdbProtocolEndpoint? = null) = AdbRuntimeFinding(
        kind = kind,
        severity = AdbFindingSeverity.HIGH,
        endpoint = endpoint,
    )

    private fun expectedServiceKey(kind: AdbMdnsServiceKind): AdbRuntimeCopyKey = when (kind) {
        AdbMdnsServiceKind.LEGACY_TCP -> AdbRuntimeCopyKey.LABEL_LEGACY_ADB
        AdbMdnsServiceKind.TLS_CONNECT -> AdbRuntimeCopyKey.LABEL_TLS_CONNECT
    }

    private fun expectedResponseKey(kind: AdbProtocolResponseKind): AdbRuntimeCopyKey = when (kind) {
        AdbProtocolResponseKind.AUTH_TOKEN -> AdbRuntimeCopyKey.LABEL_RESPONSE_AUTH_TOKEN
        AdbProtocolResponseKind.CONNECT -> AdbRuntimeCopyKey.LABEL_RESPONSE_CONNECT
        AdbProtocolResponseKind.START_TLS -> AdbRuntimeCopyKey.LABEL_RESPONSE_START_TLS
    }
}
