package com.eltavine.duckdetector.features.bootloader.data.widevine

import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyId
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WidevineTypedCopyTest {

    private val bootContext = WidevineBootContext(
        rootOfTrustUnlocked = false,
        bootStateAppearsLocked = true,
    )

    @Test
    fun `sentinel assessment attaches typed credential parity and method details`() {
        val snapshot = snapshot(systemId = WIDEVINE_SENTINEL_SYSTEM_ID)
        val evidence = WidevineCredentialRepository(WidevineCredentialSource { snapshot }).inspect(bootContext)

        val credential = evidence.findings.single { it.id == "widevine_credential" }
        assertEquals("Widevine credential", credential.label)
        assertEquals("Sentinel system ID", credential.value)
        assertEquals(BootloaderCopyId.ROW_WIDEVINE_CREDENTIAL, credential.labelSpec?.id)
        assertEquals(BootloaderCopyId.VALUE_WIDEVINE_SENTINEL_SYSTEM_ID, credential.valueSpec?.id)
        assertEquals(BootloaderCopyId.DETAIL_WIDEVINE_CREDENTIAL, credential.detailSpec?.id)
        assertEquals(7, credential.detailSpec?.args?.size)
        assertTrue(credential.detail.orEmpty().contains("Advertised level: L1"))

        val parity = evidence.findings.single { it.id == "widevine_property_parity" }
        assertEquals("Widevine Java/native parity", parity.label)
        assertEquals("Aligned", parity.value)
        assertEquals(BootloaderCopyId.ROW_WIDEVINE_PARITY, parity.labelSpec?.id)
        assertEquals(BootloaderCopyId.VALUE_ALIGNED, parity.valueSpec?.id)
        assertEquals(BootloaderCopyId.DETAIL_WIDEVINE_PARITY_VALUES, parity.detailSpec?.id)

        assertEquals("Needs review", evidence.method.summary)
        assertEquals(BootloaderCopyId.DETAIL_JOIN_LINE, evidence.method.detailSpec?.id)
        assertNotNull(evidence.method.detail)
    }

    @Test
    fun `parity mismatch keeps canonical fields and attaches typed nested copy`() {
        val snapshot = snapshot(systemId = "1234", nativeSystemId = "5678")
        val evidence = WidevineCredentialRepository(WidevineCredentialSource { snapshot }).inspect(bootContext)

        val parity = evidence.findings.single { it.id == "widevine_property_parity" }
        assertEquals("Mismatch", parity.value)
        assertTrue(parity.detail.orEmpty().contains("systemId"))
        assertEquals(BootloaderCopyId.VALUE_MISMATCH, parity.valueSpec?.id)
        assertEquals(BootloaderCopyId.DETAIL_WIDEVINE_PARITY_MISMATCH, parity.detailSpec?.id)
        assertEquals(
            "systemId",
            (parity.detailSpec?.args?.firstOrNull() as? com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyArg.Raw)?.value,
        )
    }

    @Test
    fun `unsupported scheme attaches the no-verdict detail and falls back without typed method lines`() {
        val snapshot = WidevineCredentialSnapshot(schemeSupported = false)
        val evidence = WidevineCredentialRepository(WidevineCredentialSource { snapshot }).inspect(bootContext)

        val credential = evidence.findings.single { it.id == "widevine_credential" }
        assertEquals("Unsupported", credential.value)
        assertEquals(BootloaderCopyId.VALUE_UNSUPPORTED, credential.valueSpec?.id)
        assertEquals(BootloaderCopyId.DETAIL_WIDEVINE_NO_VERDICT, credential.detailSpec?.id)
        assertEquals(
            "Widevine support could not be established; no credential verdict was emitted.",
            credential.detail,
        )
    }

    private fun snapshot(
        systemId: String,
        nativeSystemId: String = systemId,
    ): WidevineCredentialSnapshot {
        val securityLevel = WidevinePropertyRead(WidevinePropertyStatus.AVAILABLE, "L1")
        val javaId = WidevinePropertyRead(WidevinePropertyStatus.AVAILABLE, systemId)
        val nativeId = WidevinePropertyRead(WidevinePropertyStatus.AVAILABLE, nativeSystemId)
        return WidevineCredentialSnapshot(
            schemeSupported = true,
            hardwareSecureAllSupported = true,
            javaSecurityLevel = securityLevel,
            javaSystemId = javaId,
            native = WidevineNativeSnapshot(
                available = true,
                securityLevel = securityLevel,
                systemId = nativeId,
                securityLevelStatusCode = 0,
                systemIdStatusCode = 0,
            ),
        )
    }
}
