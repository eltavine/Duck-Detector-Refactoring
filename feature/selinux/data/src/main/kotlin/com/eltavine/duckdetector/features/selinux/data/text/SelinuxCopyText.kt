package com.eltavine.duckdetector.features.selinux.data.text

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxTextArg
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText

internal fun uiMsg(key: SelinuxCopyKey, vararg args: SelinuxTextArg): SelinuxText = DomainCopyText.Message(key, args.toList())

internal fun uiRaw(value: String): SelinuxText = DomainCopyText.Literal(value)

internal fun argRaw(value: Any): SelinuxTextArg = DomainCopyArg.Literal(value.toString())

internal fun argCount(value: Number): SelinuxTextArg = DomainCopyArg.Count(value.toLong())

internal fun argNested(text: SelinuxText): SelinuxTextArg = DomainCopyArg.Nested(text)

internal fun rawOrFallback(value: String?, fallbackKey: SelinuxCopyKey, vararg args: SelinuxTextArg): List<SelinuxText> =
    listOf(value?.let(::uiRaw) ?: uiMsg(fallbackKey, *args))
