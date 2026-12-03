package com.eltavine.duckdetector.features.tee.data.verification.crl

import com.eltavine.duckdetector.features.tee.data.preferences.TeeNetworkPrefs
import com.eltavine.duckdetector.features.tee.domain.TeeNetworkMode
import java.io.IOException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CrlStatusServiceChainsTest {
    private val initialPrefs = TeeNetworkPrefs(
        consentAsked = false, consentGranted = false, crlCacheJson = null, crlFetchedAt = 0L,
    )

    @Test
    fun `one refresh checks StrongBox only and shared issuer revocations without cross contamination`() = runBlocking {
        for (revoked in listOf("2", "3")) {
            var fetchCount = 0
            var embeddedCount = 0
            val service = CrlStatusService(
                consentStore = FakeTeeNetworkPrefsStore(initialPrefs.copy(consentAsked = true, consentGranted = true)),
                networkStatusProvider = CrlNetworkStatusProvider { true },
                feedFetcher = CrlFeedFetcher {
                    fetchCount++
                    """{"entries":{"$revoked":{"status":"SUSPENDED","reason":"fixture"}}}"""
                },
                embeddedStatusProvider = CrlEmbeddedStatusProvider {
                    embeddedCount++
                    """{"entries":{}}"""
                },
            )
            val (main, strongBox, empty) = service.inspectChains(listOf(
                listOf(FakeX509Certificate("1"), FakeX509Certificate("3")),
                listOf(FakeX509Certificate("2"), FakeX509Certificate("3")),
                emptyList(),
            ))
            assertEquals(1, fetchCount)
            assertEquals(1, embeddedCount)
            assertEquals(revoked == "3", main.hasHardRevocation)
            assertTrue(strongBox.hasHardRevocation)
            assertEquals("$revoked / $revoked", strongBox.revokedCertificates.single().serial)
            assertEquals(TeeNetworkMode.ACTIVE, main.networkState.mode)
            assertEquals(TeeNetworkMode.ACTIVE, strongBox.networkState.mode)
            assertEquals(TeeNetworkMode.INACTIVE, empty.networkState.mode)
            assertFalse(empty.hasHardRevocation)
        }
    }

    @Test
    fun `all chains use built in matches while awaiting consent disabled or offline`() = runBlocking {
        for (prefs in listOf(
            initialPrefs,
            initialPrefs.copy(consentAsked = true, consentGranted = false),
            initialPrefs.copy(consentAsked = true, consentGranted = true),
        )) {
            var fetchCount = 0
            val service = CrlStatusService(
                consentStore = FakeTeeNetworkPrefsStore(prefs),
                networkStatusProvider = CrlNetworkStatusProvider { false },
                feedFetcher = CrlFeedFetcher { fetchCount++; throw IOException("offline") },
                embeddedStatusProvider = embeddedStatusProvider(
                    """{"entries":{"3":{"status":"REVOKED"}}}""",
                ),
            )
            val results = service.inspectChains(listOf(
                listOf(FakeX509Certificate("1")),
                listOf(FakeX509Certificate("3")),
            ))
            val expectedMode = when {
                !prefs.consentAsked -> TeeNetworkMode.CONSENT_REQUIRED
                !prefs.consentGranted -> TeeNetworkMode.SKIPPED
                else -> TeeNetworkMode.ERROR
            }
            assertEquals(if (prefs.consentGranted) 1 else 0, fetchCount)
            assertEquals(listOf(expectedMode, expectedMode), results.map { it.networkState.mode })
            assertFalse(results[0].hasHardRevocation)
            assertTrue(results[1].hasHardRevocation)
            assertTrue(results.all { it.networkState.usedCache })
        }
    }

    @Test
    fun `empty chains skip snapshot loading and embedded failure preserves each empty outcome`() = runBlocking {
        var embeddedCount = 0
        val service = CrlStatusService(
            consentStore = FakeTeeNetworkPrefsStore(initialPrefs.copy(consentAsked = true, consentGranted = true)),
            networkStatusProvider = CrlNetworkStatusProvider { error("Unexpected network check") },
            feedFetcher = CrlFeedFetcher { error("Unexpected refresh") },
            embeddedStatusProvider = CrlEmbeddedStatusProvider { embeddedCount++; throw IOException("fixture") },
        )
        assertTrue(service.inspectChains(emptyList()).isEmpty())
        assertEquals(TeeNetworkMode.INACTIVE, service.inspectChains(listOf(emptyList())).single().networkState.mode)
        assertEquals(0, embeddedCount)
        val results = service.inspectChains(listOf(emptyList(), listOf(FakeX509Certificate("1"))))
        assertEquals(listOf(TeeNetworkMode.INACTIVE, TeeNetworkMode.ERROR), results.map { it.networkState.mode })
        assertEquals(1, embeddedCount)
    }
}
