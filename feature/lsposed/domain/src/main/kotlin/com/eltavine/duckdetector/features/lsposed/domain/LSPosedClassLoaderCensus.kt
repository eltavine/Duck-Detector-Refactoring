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

package com.eltavine.duckdetector.features.lsposed.domain

enum class LSPosedClassLoaderKind(
    val label: String,
) {
    BOOT_OR_SYSTEM("Boot and system loaders"),
    APP_OR_CONTEXT("App and thread loaders"),
    IN_MEMORY_OR_CUSTOM("In-memory and custom DEX loaders"),
    INJECTED_FRAMEWORK("Injected framework loaders"),
}

data class LSPosedDiscoveredClassLoader(
    val kind: LSPosedClassLoaderKind,
    val className: String,
    val chainSummary: String,
    /** Structured provenance for typed UI copy; [chainSummary] remains the canonical export text. */
    val chainDepth: Int? = null,
    val parentPresent: Boolean? = null,
)

data class LSPosedClassLoaderCensus(
    val jvmReachableCount: Int = 0,
    val artRegisteredCount: Int = 0,
    val censusGapCount: Int = 0,
    val artAvailable: Boolean = false,
    val entries: List<LSPosedDiscoveredClassLoader> = emptyList(),
)
