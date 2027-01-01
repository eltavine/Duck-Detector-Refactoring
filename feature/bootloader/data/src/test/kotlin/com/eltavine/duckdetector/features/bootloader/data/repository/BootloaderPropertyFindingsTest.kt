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

package com.eltavine.duckdetector.features.bootloader.data.repository

import com.eltavine.duckdetector.capability.systemproperties.domain.MultiSourcePropertyRead
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.features.bootloader.data.rules.BootloaderCatalog
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BootloaderPropertyFindingsTest {

    @Test
    fun `vbmeta digest of empty sha256 input is danger that sets the verdict`() {
        val finding = vbmetaDigestFinding(EMPTY_SHA256)

        assertEquals(BootloaderFindingSeverity.DANGER, finding.severity)
        assertFalse(finding.corroborating)
        assertEquals("Empty-input digest", finding.value)
        assertTrue(finding.detail.orEmpty().contains("SHA-256 digest of empty input"))
        assertTrue(finding.detail.orEmpty().contains("Observed value: $EMPTY_SHA256"))
    }

    @Test
    fun `vbmeta digest of empty sha512 input is danger`() {
        val finding = vbmetaDigestFinding(EMPTY_SHA512)

        assertEquals(BootloaderFindingSeverity.DANGER, finding.severity)
        assertTrue(finding.detail.orEmpty().contains("SHA-512 digest of empty input"))
    }

    @Test
    fun `empty input digest matches regardless of case and padding`() {
        val finding = vbmetaDigestFinding(" ${EMPTY_SHA256.uppercase()} ")

        assertEquals(BootloaderFindingSeverity.DANGER, finding.severity)
    }

    @Test
    fun `vbmeta digest of loaded images stays info`() {
        val finding = vbmetaDigestFinding(IMAGE_DIGEST)

        assertEquals(BootloaderFindingSeverity.INFO, finding.severity)
        assertEquals(IMAGE_DIGEST, finding.value)
        assertFalse(finding.detail.orEmpty().contains("empty input"))
    }

    @Test
    fun `empty input vbmeta digest marks the property catalog as danger`() {
        assertTrue(BootloaderPropertyContext.from(reads(EMPTY_SHA256)).hasDangerProperty)
        assertFalse(BootloaderPropertyContext.from(reads(IMAGE_DIGEST)).hasDangerProperty)
    }

    @Test
    fun `unknown ro bootloader is reported as info with explanatory detail`() {
        val reads = propertyReads(BootloaderCatalog.BOOTLOADER, "unknown")
        val context = BootloaderPropertyContext.from(reads)
        val finding = buildPropertyFindings(context, reads).single()

        assertEquals(BootloaderFindingSeverity.INFO, finding.severity)
        assertEquals("ro.bootloader", finding.label)
        assertEquals("Unknown", finding.value)
        assertTrue(finding.detail.orEmpty().contains("androidboot.bootloader"))
        assertTrue(finding.detail.orEmpty().contains("Observed value: unknown"))
        assertFalse(context.hasDangerProperty)
        assertFalse(context.hasWarningProperty)
    }

    @Test
    fun `blank ro bootloader is reported as unknown info finding`() {
        val reads = propertyReads(BootloaderCatalog.BOOTLOADER, "")
        val finding = buildPropertyFindings(BootloaderPropertyContext.empty(), reads).single()

        assertEquals(BootloaderFindingSeverity.INFO, finding.severity)
        assertEquals("Unknown", finding.value)
        assertTrue(finding.detail.orEmpty().contains("androidboot.bootloader"))
        assertTrue(finding.detail.orEmpty().contains("Observed value: (empty)"))
    }

    @Test
    fun `populated ro bootloader stays plain info without unknown note`() {
        val reads = propertyReads(BootloaderCatalog.BOOTLOADER, "c1-0.4-1234567")
        val finding = buildPropertyFindings(BootloaderPropertyContext.empty(), reads).single()

        assertEquals(BootloaderFindingSeverity.INFO, finding.severity)
        assertEquals("c1-0.4-1234567", finding.value)
        assertFalse(finding.detail.orEmpty().contains("androidboot.bootloader"))
        assertTrue(finding.detail.orEmpty().contains("Observed value: c1-0.4-1234567"))
    }

    private fun vbmetaDigestFinding(value: String) =
        buildPropertyFindings(BootloaderPropertyContext.empty(), reads(value)).single()

    private fun reads(vbmetaDigest: String): Map<String, MultiSourcePropertyRead> {
        return propertyReads(BootloaderCatalog.VBMETA_DIGEST, vbmetaDigest)
    }

    private fun propertyReads(property: String, value: String): Map<String, MultiSourcePropertyRead> {
        return mapOf(
            property to MultiSourcePropertyRead(
                property = property,
                category = SystemPropertyCategory.VERIFIED_BOOT,
                preferredValue = value,
                preferredSource = SystemPropertySource.REFLECTION,
                sourceValues = mapOf(SystemPropertySource.REFLECTION to value),
            ),
        )
    }

    private companion object {
        const val EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        const val EMPTY_SHA512 =
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        const val IMAGE_DIGEST = "74ff0077db9a6a22058c1d11dbb1107916fcb1c096399309f6d9e9d91eba8f13"
    }
}
