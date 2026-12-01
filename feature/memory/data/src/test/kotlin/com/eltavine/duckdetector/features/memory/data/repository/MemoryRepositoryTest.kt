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

package com.eltavine.duckdetector.features.memory.data.repository

import com.eltavine.duckdetector.features.memory.data.native.MemoryFindingCoverage
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeFinding
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeSnapshot
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MemoryRepositoryTest {

    private val repository = MemoryRepository()

    @Test
    fun `native test mapped system inode finding remains a detection`() {
        val methods = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                findings = listOf(
                    MemoryNativeFinding(
                        section = "MAPS", category = "SMAPS",
                        label = "Executable system mapping inode differs",
                        severity = "HIGH", detail = "/system/lib64/libc.so",
                    ),
                ),
            ),
        )
        val maps = methods.first { it.label == "maps + smaps" }
        assertEquals("Anomaly", maps.summary)
        assertEquals(MemoryMethodOutcome.DETECTED, maps.outcome)
    }

    @Test
    fun `native test legacy odex and argv findings remain detected`() {
        for (label in listOf("ART ODEX inlining option observed", "Legacy Zygisk argv marker")) {
            val methods = repository.buildMethods(MemoryNativeSnapshot(
                available = true,
                findings = listOf(MemoryNativeFinding(
                    section = "MAPS", category = "LEGACY", label = label,
                    severity = "HIGH", detail = "NativeTest positive predicate",
                )),
            ))
            assertEquals(label, MemoryMethodOutcome.DETECTED,
                methods.first { it.label == "maps + smaps" }.outcome)
        }
    }

    @Test
    fun `native bridge state observation is not a hook verdict`() {
        val methods = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                findings = listOf(
                    MemoryNativeFinding(
                        section = "LINKER", category = "NATIVE_BRIDGE",
                        label = "Android NativeBridge runtime state",
                        severity = "LOW", detail = "Available=true",
                    ),
                ),
            ),
        )
        val loader = methods.first { it.label == "Loader visibility" }
        assertEquals("Observation", loader.summary)
        assertEquals(MemoryMethodOutcome.CLEAN, loader.outcome)
    }

    @Test
    fun `ambiguous legacy map observations do not turn into clean or warning`() {
        for (label in listOf("ART app JIT cache view identity differs",
            "Framework JAR backing identity unavailable", "Framework JAR mapped device differs",
            "ART ODEX coverage limited", "Executable mapping device differs", "Executable mapping coverage limited")) {
            val methods = repository.buildMethods(MemoryNativeSnapshot(available = true, findings = listOf(
                MemoryNativeFinding(section = "MAPS", category = "SMAPS", label = label, severity = "LOW", detail = "sample"),
            )))
            assertEquals(label, MemoryMethodOutcome.SUPPORT, methods.first { it.label == "maps + smaps" }.outcome)
        }
    }

    @Test
    fun `native bridge partial state remains support`() {
        for ((label, outcome) in listOf("NativeBridge state unavailable" to MemoryMethodOutcome.SUPPORT)) {
            val methods = repository.buildMethods(MemoryNativeSnapshot(available = true, findings = listOf(
                MemoryNativeFinding(section = "LINKER", category = "NATIVE_BRIDGE", label = label,
                    severity = if (outcome == MemoryMethodOutcome.REVIEW) "MEDIUM" else "LOW", detail = "sample"),
            )))
            assertEquals(label, outcome, methods.first { it.label == "Loader visibility" }.outcome)
        }
    }

    @Test
    fun `legacy linker and own text observations preserve warning and support`() {
        for ((label, section, method, outcome) in listOf(
            LegacyObservation("Child hardware debug registers configured", "LINKER", "Loader visibility", MemoryMethodOutcome.REVIEW),
            LegacyObservation("Debugger link map mismatch", "LINKER", "Loader visibility", MemoryMethodOutcome.REVIEW),
            LegacyObservation("Debugger link map unavailable", "LINKER", "Loader visibility", MemoryMethodOutcome.SUPPORT),
            LegacyObservation("Own executable text differs", "MAPS", "maps + smaps", MemoryMethodOutcome.DETECTED),
            LegacyObservation("Own executable text unavailable", "MAPS", "maps + smaps", MemoryMethodOutcome.SUPPORT),
        )) {
            val snapshot = MemoryNativeSnapshot(available = true, findings = listOf(
                MemoryNativeFinding(section = section, category = "LEGACY", label = label,
                    severity = when (outcome) {
                        MemoryMethodOutcome.DETECTED -> "HIGH"
                        MemoryMethodOutcome.REVIEW -> "MEDIUM"
                        else -> "LOW"
                    }, detail = "sample"),
            ))
            assertEquals(label, outcome, repository.buildMethods(snapshot).first { it.label == method }.outcome)
        }
    }

    @Test
    fun `full ELF mismatch independently detects and incomplete comparison is still support`() {
        val auxiliary = MemoryNativeFinding(
            section = "MAPS", category = "SYSTEM_TEXT", label = "System executable text differs",
            severity = "HIGH", detail = "sample",
        )
        val incomplete = auxiliary.copy(label = "System executable text unavailable", severity = "LOW")
        val snapshot = MemoryNativeSnapshot(available = true, findings = listOf(auxiliary))
        fun mapsOutcome(value: MemoryNativeSnapshot) =
            repository.buildMethods(value).first { it.label == "maps + smaps" }.outcome
        assertEquals(MemoryMethodOutcome.DETECTED, mapsOutcome(snapshot))
        assertEquals(MemoryMethodOutcome.DETECTED, mapsOutcome(snapshot.copy(systemCopyModified = true)))
        assertEquals(MemoryMethodOutcome.SUPPORT, mapsOutcome(snapshot.copy(findings = listOf(incomplete))))
        assertEquals(MemoryMethodOutcome.DETECTED, mapsOutcome(snapshot.copy(systemCopyModified = true, findings = listOf(incomplete))))
    }

    @Test
    fun `native test native bridge error and original linker positives remain detected`() {
        for (label in listOf(
            "NativeTest NativeBridgeError positive",
            "NativeTest NativeBridge VM pointer delta positive",
            "NativeTest FindUnload abnormal soinfo address",
            "NativeTest hardware breakpoint anomaly",
        )) {
            val methods = repository.buildMethods(MemoryNativeSnapshot(
                available = true,
                findings = listOf(MemoryNativeFinding(
                    section = "LINKER", category = "LEGACY", label = label,
                    severity = "HIGH", detail = "original NativeTest predicate",
                )),
            ))
            assertEquals(label, MemoryMethodOutcome.DETECTED,
                methods.first { it.label == "Loader visibility" }.outcome)
        }
    }

    private data class LegacyObservation(val label: String, val section: String, val method: String, val outcome: MemoryMethodOutcome)

    @Test
    fun `entry prologue is unsupported on ABIs without its instruction patterns`() {
        val methods = repository.buildMethods(
            MemoryNativeSnapshot(available = true, hookChecksRan = true, entryChecksSupported = false),
        )

        assertEquals(MemoryMethodOutcome.CLEAN, methods.first { it.label == "GOT/PLT resolution" }.outcome)
        val prologue = methods.first { it.label == "Entry prologue" }
        assertEquals("Unsupported ABI", prologue.summary)
        assertEquals(MemoryMethodOutcome.SUPPORT, prologue.outcome)
    }

    @Test
    fun `hook rows are unavailable when symbol resolution never ran`() {
        val methods = repository.buildMethods(MemoryNativeSnapshot(available = true, entryChecksSupported = true))

        listOf("GOT/PLT resolution", "Entry prologue").forEach { label ->
            assertEquals(label, MemoryMethodOutcome.SUPPORT, methods.first { it.label == label }.outcome)
        }
    }

    @Test
    fun `hook rows stay clean when both checks ran on a supported ABI`() {
        val methods = repository.buildMethods(
            MemoryNativeSnapshot(available = true, hookChecksRan = true, entryChecksSupported = true),
        )

        assertEquals(MemoryMethodOutcome.CLEAN, methods.first { it.label == "Entry prologue" }.outcome)
    }

    @Test
    fun `loader visibility stays clean and explains a process without a vdso`() {
        val loader = repository.buildMethods(MemoryNativeSnapshot(available = true, vdsoChecksRan = false))
            .first { it.label == "Loader visibility" }

        assertEquals(MemoryMethodOutcome.CLEAN, loader.outcome)
        assertTrue(loader.detail.contains("no vDSO"))
    }

    @Test
    fun `loader visibility reviews a remapped vdso once the checks ran`() {
        val loader = repository.buildMethods(
            MemoryNativeSnapshot(available = true, vdsoChecksRan = true, vdsoRemapped = true),
        ).first { it.label == "Loader visibility" }

        assertEquals(MemoryMethodOutcome.REVIEW, loader.outcome)
        assertTrue(loader.detail.contains("[vdso] view"))
    }

    @Test
    fun `sanitizes benign zygote jit swapped pages`() {
        val snapshot = MemoryNativeSnapshot(
            available = true,
            swappedExec = true,
            findings = listOf(
                MemoryNativeFinding(
                    section = "MAPS",
                    category = "SMAPS",
                    label = "Swapped executable pages",
                    severity = "MEDIUM",
                    detail = "[anon:dalvik-zygote-jit-code-cache] has 16 kB swapped executable pages",
                ),
            ),
        )

        val sanitized = repository.sanitizeSnapshot(snapshot)
        val mapsMethod = repository.buildMethods(sanitized).first { it.label == "maps + smaps" }

        assertFalse(sanitized.swappedExec)
        assertTrue(sanitized.findings.isEmpty())
        assertEquals("Clean", mapsMethod.summary)
        assertEquals(MemoryMethodOutcome.CLEAN, mapsMethod.outcome)
    }

    @Test
    fun `keeps swapped executable finding for non ART mapping`() {
        val snapshot = MemoryNativeSnapshot(
            available = true,
            swappedExec = true,
            findings = listOf(
                MemoryNativeFinding(
                    section = "MAPS",
                    category = "SMAPS",
                    label = "Swapped executable pages",
                    severity = "MEDIUM",
                    detail = "/system/lib64/libc.so has 4 kB swapped executable pages",
                ),
            ),
        )

        val sanitized = repository.sanitizeSnapshot(snapshot)
        val mapsMethod = repository.buildMethods(sanitized).first { it.label == "maps + smaps" }

        assertTrue(sanitized.swappedExec)
        assertEquals(1, sanitized.findings.size)
        assertEquals("Review", mapsMethod.summary)
        assertEquals(MemoryMethodOutcome.REVIEW, mapsMethod.outcome)
    }

    @Test
    fun `sanitizes ashmem zygote jit swapped pages variant`() {
        val finding = MemoryNativeFinding(
            section = "MAPS",
            category = "SMAPS",
            label = "Swapped executable pages",
            severity = "MEDIUM",
            detail = "/dev/ashmem/dalvik-zygote-jit-code-cache has 8 kB swapped executable pages",
        )

        assertTrue(repository.isBenignArtCodeCacheSwapFinding(finding))
    }

    @Test
    fun `sanitizes plain dalvik zygote jit token variant`() {
        val finding = MemoryNativeFinding(
            section = "MAPS",
            category = "SMAPS",
            label = "Swapped executable pages",
            severity = "MEDIUM",
            detail = "dalvik-zygote-jit-code-cache has 4 kB swapped executable pages",
        )

        assertTrue(repository.isBenignArtCodeCacheSwapFinding(finding))
    }

    @Test
    fun `sanitizes anon shmem dalvik jit token variant`() {
        val finding = MemoryNativeFinding(
            section = "MAPS",
            category = "SMAPS",
            label = "Swapped executable pages",
            severity = "MEDIUM",
            detail = "[anon_shmem:dalvik-zygote-jit-code-cache] has 16 kB swapped executable pages",
        )

        assertTrue(repository.isBenignArtCodeCacheSwapFinding(finding))
    }

    @Test
    fun `copied system code that matches its file leaves the row clean`() {
        val mapsMethod = repository.buildMethods(
            MemoryNativeSnapshot(available = true, systemAnonymousExec = true),
        ).first { it.label == "maps + smaps" }

        assertEquals("Clean", mapsMethod.summary)
        assertEquals(MemoryMethodOutcome.CLEAN, mapsMethod.outcome)
    }

    @Test
    fun `copied system code that could not be compared is review`() {
        val mapsMethod = repository.buildMethods(
            MemoryNativeSnapshot(available = true, systemAnonymousExec = true, systemCopyUnverified = true),
        ).first { it.label == "maps + smaps" }

        assertEquals("Review", mapsMethod.summary)
        assertEquals(MemoryMethodOutcome.REVIEW, mapsMethod.outcome)
    }

    @Test
    fun `copied system code that differs from its file is an anomaly`() {
        val mapsMethod = repository.buildMethods(
            MemoryNativeSnapshot(
                available = true,
                systemAnonymousExec = true,
                systemCopyModified = true,
                systemCopyUnverified = true,
            ),
        ).first { it.label == "maps + smaps" }

        assertEquals("Anomaly", mapsMethod.summary)
        assertEquals(MemoryMethodOutcome.DETECTED, mapsMethod.outcome)
    }

    @Test
    fun `anonymous executable mappings stay an anomaly`() {
        val mapsMethod = repository.buildMethods(
            MemoryNativeSnapshot(available = true, anonymousExec = true, systemAnonymousExec = true),
        ).first { it.label == "maps + smaps" }

        assertEquals("Anomaly", mapsMethod.summary)
        assertEquals(MemoryMethodOutcome.DETECTED, mapsMethod.outcome)
    }

    @Test
    fun `sanitizing keeps anonymous pages on the WebView provider's mapping`() {
        val snapshot = MemoryNativeSnapshot(
            available = true,
            systemAnonymousExec = true,
            findings = listOf(
                MemoryNativeFinding(
                    section = "MAPS",
                    category = "SMAPS",
                    label = "Anonymous executable pages on system mapping",
                    severity = "MEDIUM",
                    detail = "/product/app/webview/webview.apk reports 4 kB anonymous executable pages",
                ),
            ),
        )

        assertEquals(snapshot, repository.sanitizeSnapshot(snapshot))
    }

    @Test
    fun `all applicable legacy collection failures prevent clean methods`() {
        val labels = listOf(
            "Legacy Zygisk stack unavailable" to "maps + smaps",
            "Child hardware SETREGSET unavailable" to "Loader visibility",
            "NativeTest FindUnload unavailable" to "Loader visibility",
            "Continuous AntiDebug unavailable" to "Loader visibility",
            "Continuous AntiDebug coverage incomplete" to "Loader visibility",
            "Continuous self-text unavailable" to "Loader visibility",
            "Continuous hardware breakpoint unavailable" to "Loader visibility",
        )
        for ((label, method) in labels) {
            val failure = MemoryNativeFinding("LINKER", "LEGACY", label, "LOW", "sample")
            val snapshot = MemoryNativeSnapshot(available = true, findings = listOf(failure))
            assertEquals(label, MemoryMethodOutcome.SUPPORT,
                repository.buildMethods(snapshot).single { it.label == method }.outcome)
        }
        val typed = MemoryNativeFinding("MAPS", "LEGACY", "Any presentation label", "LOW", "sample",
            MemoryFindingCoverage.INCOMPLETE)
        assertEquals(MemoryMethodOutcome.SUPPORT, repository.buildMethods(
            MemoryNativeSnapshot(available = true, findings = listOf(typed))).single { it.label == "maps + smaps" }.outcome)
        val unsupported = MemoryNativeFinding("LINKER", "HWDEBUG",
            "Child hardware debug unsupported ABI", "LOW", "not applicable", MemoryFindingCoverage.NOT_APPLICABLE)
        assertEquals(MemoryMethodOutcome.CLEAN, repository.buildMethods(
            MemoryNativeSnapshot(available = true, findings = listOf(unsupported)),
        ).single { it.label == "Loader visibility" }.outcome)
    }

}
