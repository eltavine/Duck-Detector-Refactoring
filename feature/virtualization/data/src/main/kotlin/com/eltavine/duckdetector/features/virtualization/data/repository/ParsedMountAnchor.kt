/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.virtualization.data.repository

internal data class ParsedMountAnchor(
    val mountId: String,
    val majorMinor: String,
    val root: String,
    val mountPoint: String,
    val fsType: String,
    val source: String,
) {
    val semanticKey: String
        get() = listOf(
            normalizeMountField(majorMinor),
            normalizeMountPath(root),
            normalizeMountPath(mountPoint),
            normalizeMountField(fsType),
            normalizeMountPath(source),
        ).joinToString("|")

    fun semanticSummary(): String {
        return "dev=$majorMinor root=$root point=$mountPoint fs=$fsType source=$source"
    }

    companion object {
        fun parse(raw: String): ParsedMountAnchor? {
            if (raw.isBlank()) return null
            val parts = raw.split('|', limit = 6)
            if (parts.size != 6) return null
            return ParsedMountAnchor(
                mountId = parts[0].trim(),
                majorMinor = parts[1].trim(),
                root = parts[2].trim(),
                mountPoint = parts[3].trim(),
                fsType = parts[4].trim(),
                source = parts[5].trim(),
            )
        }

        private fun normalizeMountField(value: String): String = value.trim().lowercase()

        private fun normalizeMountPath(value: String): String {
            val normalized = value.trim().replace('\\', '/').replace(Regex("/+"), "/")
            return if (normalized.length > 1 && normalized.endsWith('/')) {
                normalized.dropLast(1).lowercase()
            } else {
                normalized.lowercase()
            }
        }
    }
}
