/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.eltavine.duckdetector.features.virtualization.presentation.copy

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyArg
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopySeparator
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyText

/** Converts pure-JVM semantic copy descriptors into resolver input. */
object VirtualizationCopyMapper {
    fun key(id: VirtualizationCopyId): VirtualizationCopyKey {
        return VirtualizationCopyKey.valueOf(id.name)
    }

    fun toUiText(text: DomainCopyText<*>): UiText {
        return when (text) {
            is DomainCopyText.Literal -> UiText.Literal(text.value)
            is DomainCopyText.Message -> UiText.Message(
                key = key(text.key as? VirtualizationCopyId ?: error("Non-Virtualization copy key")),
                args = text.args.map(::toTextArg),
            )
            is DomainCopyText.Plural -> UiText.Plural(
                key = key(text.key as? VirtualizationCopyId ?: error("Non-Virtualization copy key")),
                count = text.count,
                args = text.args.map(::toTextArg),
            )
            is DomainCopyText.Join -> join(
                text.parts.map(::toUiText),
                text.separator,
            )
        }
    }

    fun resolve(copy: VirtualizationCopyText?, fallback: String): UiText {
        return copy?.let(::toUiText) ?: UiText.Literal(fallback)
    }

    fun resolveOptional(copy: VirtualizationCopyText?, fallback: String?): UiText? {
        if (copy != null) return toUiText(copy)
        return fallback?.let(UiText::Literal)
    }

    fun message(id: VirtualizationCopyId, vararg args: VirtualizationCopyArg): UiText {
        return toUiText(DomainCopyText.Message(id, args.toList()))
    }

    fun plural(id: VirtualizationCopyId, count: Int, vararg args: VirtualizationCopyArg): UiText {
        return toUiText(DomainCopyText.Plural(id, count.toLong(), args.toList()))
    }

    private fun toTextArg(arg: DomainCopyArg<*>): TextArg {
        return when (arg) {
            is DomainCopyArg.Literal -> TextArg.Literal(arg.value)
            is DomainCopyArg.Count -> TextArg.Count(arg.value)
            is DomainCopyArg.Nested -> TextArg.Nested(toUiText(arg.text))
            else -> error("Unsupported Virtualization copy argument")
        }
    }

    private fun join(parts: List<UiText>, separator: VirtualizationCopySeparator): UiText {
        if (parts.isEmpty()) return UiText.Literal("")
        val key = when (separator) {
            VirtualizationCopySeparator.INLINE -> VirtualizationCopyKey.JOIN_INLINE
            VirtualizationCopySeparator.LINE -> VirtualizationCopyKey.JOIN_LINES
            VirtualizationCopySeparator.BLOCK -> VirtualizationCopyKey.JOIN_BLOCKS
            VirtualizationCopySeparator.COMMA -> VirtualizationCopyKey.JOIN_COMMA
        }
        return parts.drop(1).fold(parts.first()) { combined, next ->
            UiText.Message(key, listOf(TextArg.Nested(combined), TextArg.Nested(next)))
        }
    }
}
