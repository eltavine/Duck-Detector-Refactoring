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

package com.eltavine.duckdetector.features.selinux.data.repository

import com.eltavine.duckdetector.features.selinux.data.text.argRaw
import com.eltavine.duckdetector.features.selinux.data.text.uiMsg
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyAnalysis
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNote
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyWeakness
import java.io.File

internal fun analyzePolicy(
    processContext: String?,
    policyVersionReader: () -> Int? = { readPolicyVersion() },
    securityClassCounter: () -> Pair<Int, List<String>> = { countSecurityClasses() },
    permissiveDomainChecker: (String?) -> List<String> = { checkPermissiveDomains(it) },
): SelinuxPolicyAnalysis {
    val notes = mutableListOf<SelinuxPolicyNote>()
    var weaknessScore = 0

    val policyVersion = policyVersionReader()
    val policyVersionOk = policyVersion != null && policyVersion >= MIN_EXPECTED_POLICY_VERSION
    if (policyVersion != null) {
        if (policyVersionOk) {
            notes += SelinuxPolicyNote(
                SelinuxPolicyNoteKind.VERSION_MEETS_MINIMUM,
                "Policy version $policyVersion meets minimum $MIN_EXPECTED_POLICY_VERSION",
                textCopy = uiMsg(
                    SelinuxRowsCopyKey.POLICY_NOTE_VERSION_MEETS_MINIMUM,
                    argRaw(policyVersion),
                    argRaw(MIN_EXPECTED_POLICY_VERSION),
                ),
            )
        } else {
            notes += SelinuxPolicyNote(
                SelinuxPolicyNoteKind.VERSION_BELOW_MINIMUM,
                "Policy version $policyVersion is below minimum $MIN_EXPECTED_POLICY_VERSION",
                textCopy = uiMsg(
                    SelinuxRowsCopyKey.POLICY_NOTE_VERSION_BELOW_MINIMUM,
                    argRaw(policyVersion),
                    argRaw(MIN_EXPECTED_POLICY_VERSION),
                ),
            )
            weaknessScore += 2
        }
    } else {
        notes += SelinuxPolicyNote(
            SelinuxPolicyNoteKind.VERSION_UNREADABLE,
            "Policy version unreadable",
            textCopy = uiMsg(SelinuxRowsCopyKey.POLICY_NOTE_VERSION_UNREADABLE),
        )
    }

    val (classCount, foundClasses) = securityClassCounter()
    val missingClasses = EXPECTED_CLASSES.filter { expected ->
        foundClasses.none { it.equals(expected, ignoreCase = true) }
    }
    val classCountOk = classCount >= EXPECTED_CLASSES.size && missingClasses.isEmpty()
    if (classCount > 0) {
        if (classCountOk) {
            notes += SelinuxPolicyNote(
                SelinuxPolicyNoteKind.CLASSES_COMPLETE,
                "Security classes look complete ($classCount)",
                textCopy = uiMsg(
                    SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_COMPLETE,
                    argRaw(classCount),
                ),
            )
        } else {
            val missing = missingClasses.joinToString()
            notes += SelinuxPolicyNote(
                SelinuxPolicyNoteKind.CLASSES_MISSING,
                "Security classes missing: $missing",
                textCopy = uiMsg(SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_MISSING, argRaw(missing)),
            )
            weaknessScore += missingClasses.size
        }
    } else {
        notes += SelinuxPolicyNote(
            SelinuxPolicyNoteKind.CLASSES_UNREADABLE,
            "Security classes unreadable",
            textCopy = uiMsg(SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_UNREADABLE),
        )
    }

    val contextType = processContext?.split(":")?.getOrNull(2)
    val dangerousTypesFound = DANGEROUS_TYPES.filter { dangerous ->
        contextType?.contains(dangerous, ignoreCase = true) == true
    }
    if (dangerousTypesFound.isNotEmpty()) {
        weaknessScore += dangerousTypesFound.size * 3
        val dangerous = dangerousTypesFound.joinToString()
        notes += SelinuxPolicyNote(
            SelinuxPolicyNoteKind.DANGEROUS_CONTEXT_TYPES,
            "Dangerous context types: $dangerous",
            textCopy = uiMsg(SelinuxRowsCopyKey.POLICY_NOTE_DANGEROUS_CONTEXT_TYPES, argRaw(dangerous)),
        )
    } else if (contextType != null) {
        notes += SelinuxPolicyNote(
            SelinuxPolicyNoteKind.CONTEXT_TYPE_NORMAL,
            "Context type '$contextType' looks normal",
            textCopy = uiMsg(SelinuxRowsCopyKey.POLICY_NOTE_CONTEXT_TYPE_NORMAL, argRaw(contextType)),
        )
    }

    val permissiveDomains = permissiveDomainChecker(processContext)
    if (permissiveDomains.isNotEmpty()) {
        weaknessScore += permissiveDomains.size * 2
        val permissive = permissiveDomains.joinToString()
        notes += SelinuxPolicyNote(
            SelinuxPolicyNoteKind.PERMISSIVE_DOMAINS_FOUND,
            "Permissive domains found: $permissive",
            textCopy = uiMsg(SelinuxRowsCopyKey.POLICY_NOTE_PERMISSIVE_DOMAINS_FOUND, argRaw(permissive)),
        )
    } else {
        notes += SelinuxPolicyNote(
            SelinuxPolicyNoteKind.NO_PERMISSIVE_DOMAINS,
            "No permissive domains detected",
            textCopy = uiMsg(SelinuxRowsCopyKey.POLICY_NOTE_NO_PERMISSIVE_DOMAINS),
        )
    }

    val weakness = when {
        weaknessScore >= 5 -> SelinuxPolicyWeakness.SEVERE
        weaknessScore >= 3 -> SelinuxPolicyWeakness.MODERATE
        weaknessScore >= 1 -> SelinuxPolicyWeakness.MINOR
        else -> SelinuxPolicyWeakness.NONE
    }

    return SelinuxPolicyAnalysis(
        policyVersion = policyVersion,
        policyVersionOk = policyVersionOk,
        classCount = classCount,
        classCountOk = classCountOk,
        foundClasses = foundClasses,
        missingClasses = missingClasses,
        dangerousTypesFound = dangerousTypesFound,
        permissiveDomains = permissiveDomains,
        processContext = processContext,
        contextType = contextType,
        weakness = weakness,
        notes = notes,
    )
}

private fun readPolicyVersion(): Int? {
    return try {
        val file = File(SELINUX_POLICY_VERSION_PATH)
        if (file.exists() && file.canRead()) {
            file.readText().trim().toIntOrNull()
        } else {
            null
        }
    } catch (_: Exception) {
        null
    }
}

private fun countSecurityClasses(): Pair<Int, List<String>> {
    return try {
        val classDir = File(SELINUX_CLASS_PATH)
        if (classDir.exists() && classDir.isDirectory) {
            val classes = classDir.listFiles()
                ?.filter { it.isDirectory }
                ?.map { it.name }
                .orEmpty()
            classes.size to classes
        } else {
            0 to emptyList()
        }
    } catch (_: Exception) {
        0 to emptyList()
    }
}

private fun checkPermissiveDomains(processContext: String?): List<String> {
    if (processContext.isNullOrBlank()) {
        return emptyList()
    }
    return if (processContext.contains("permissive", ignoreCase = true)) {
        listOf(processContext.split(":").getOrNull(2) ?: "unknown")
    } else {
        emptyList()
    }
}

private const val MIN_EXPECTED_POLICY_VERSION = 28

private val DANGEROUS_TYPES = listOf(
    "su",
    "supersu",
    "magisk",
    "permissive",
    "unconfined",
    "shell",
)

private val EXPECTED_CLASSES = listOf(
    "file",
    "dir",
    "process",
    "capability",
    "socket",
    "binder",
)

private const val SELINUX_POLICY_VERSION_PATH = "/sys/fs/selinux/policyvers"
private const val SELINUX_CLASS_PATH = "/sys/fs/selinux/class"
