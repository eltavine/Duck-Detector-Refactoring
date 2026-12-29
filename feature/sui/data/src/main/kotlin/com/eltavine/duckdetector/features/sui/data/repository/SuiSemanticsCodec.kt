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

package com.eltavine.duckdetector.features.sui.data.repository

import android.os.Parcel
import com.eltavine.duckdetector.features.sui.domain.SuiDetailArg
import com.eltavine.duckdetector.features.sui.domain.SuiDetailKind
import com.eltavine.duckdetector.features.sui.domain.SuiFixedLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignalDetail
import com.eltavine.duckdetector.features.sui.domain.SuiSignalLabel

/**
 * Carries typed semantics beside the existing label/detail strings in the isolated-service
 * Parcel protocol. The canonical strings remain authoritative for wire validation.
 */
private const val LABEL_FIXED = 1
private const val LABEL_RULE_PATH = 2
private const val LABEL_ISOLATED = 3
private const val LABEL_RAW = 4
private const val DETAIL_RAW = 1
private const val DETAIL_MESSAGE = 2
private const val DETAIL_APPEND_DESCRIPTOR = 3
private const val DETAIL_APPEND_ELAPSED = 4
private const val DETAIL_ISOLATED_UID = 5
private const val ARG_RAW = 1
private const val ARG_COUNT = 2
private const val MAX_ARGS = 16
private const val MAX_NESTING = 32

internal fun Parcel.writeSignalLabel(label: SuiSignalLabel) {
    when (label) {
        is SuiSignalLabel.Fixed -> {
            writeInt(LABEL_FIXED)
            writeInt(label.kind.ordinal)
        }
        is SuiSignalLabel.RulePath -> {
            writeInt(LABEL_RULE_PATH)
            writeString(label.path)
        }
        is SuiSignalLabel.Isolated -> {
            writeInt(LABEL_ISOLATED)
            writeSignalLabel(label.inner)
        }
        is SuiSignalLabel.Raw -> {
            writeInt(LABEL_RAW)
            writeString(label.text)
        }
    }
}

internal fun Parcel.readSignalLabel(): SuiSignalLabel? = readSignalLabel(0)

private fun Parcel.readSignalLabel(depth: Int): SuiSignalLabel? {
    if (depth > MAX_NESTING) return null
    return when (readInt()) {
        LABEL_FIXED -> SuiFixedLabel.entries.getOrNull(readInt())?.let(::fixedLabel)
        LABEL_RULE_PATH -> readString()?.let(SuiSignalLabel::RulePath)
        LABEL_ISOLATED -> readSignalLabel(depth + 1)?.let(SuiSignalLabel::Isolated)
        LABEL_RAW -> readString()?.let(SuiSignalLabel::Raw)
        else -> null
    }
}

internal fun Parcel.writeSignalDetail(detail: SuiSignalDetail) {
    when (detail) {
        is SuiSignalDetail.Raw -> {
            writeInt(DETAIL_RAW)
            writeString(detail.text)
        }
        is SuiSignalDetail.Message -> {
            writeInt(DETAIL_MESSAGE)
            writeInt(detail.kind.ordinal)
            writeInt(detail.args.size)
            detail.args.forEach(::writeDetailArg)
        }
        is SuiSignalDetail.AppendDescriptor -> {
            writeInt(DETAIL_APPEND_DESCRIPTOR)
            writeSignalDetail(detail.base)
            writeSignalDetail(detail.descriptor)
        }
        is SuiSignalDetail.AppendElapsed -> {
            writeInt(DETAIL_APPEND_ELAPSED)
            writeSignalDetail(detail.base)
            writeLong(detail.elapsedMillis)
        }
        is SuiSignalDetail.IsolatedUid -> {
            writeInt(DETAIL_ISOLATED_UID)
            writeInt(detail.uid)
            writeSignalDetail(detail.inner)
        }
    }
}

private fun Parcel.writeDetailArg(arg: SuiDetailArg) {
    when (arg) {
        is SuiDetailArg.Raw -> {
            writeInt(ARG_RAW)
            writeString(arg.value)
        }
        is SuiDetailArg.Count -> {
            writeInt(ARG_COUNT)
            writeLong(arg.value)
        }
    }
}

internal fun Parcel.readSignalDetail(): SuiSignalDetail? = readSignalDetail(0)

private fun Parcel.readSignalDetail(depth: Int): SuiSignalDetail? {
    if (depth > MAX_NESTING) return null
    return when (readInt()) {
        DETAIL_RAW -> readString()?.let(SuiSignalDetail::Raw)
        DETAIL_MESSAGE -> {
            val kind = SuiDetailKind.entries.getOrNull(readInt())
            val size = readInt()
            if (kind == null || size !in 0..MAX_ARGS) return null
            val args = ArrayList<SuiDetailArg>(size)
            repeat(size) { args.add(readDetailArg() ?: return null) }
            SuiSignalDetail.Message(kind, args)
        }
        DETAIL_APPEND_DESCRIPTOR -> {
            val base = readSignalDetail(depth + 1) ?: return null
            val descriptor = readSignalDetail(depth + 1) ?: return null
            SuiSignalDetail.AppendDescriptor(base, descriptor)
        }
        DETAIL_APPEND_ELAPSED -> {
            val base = readSignalDetail(depth + 1) ?: return null
            SuiSignalDetail.AppendElapsed(base, readLong())
        }
        DETAIL_ISOLATED_UID -> {
            val uid = readInt()
            val inner = readSignalDetail(depth + 1) ?: return null
            SuiSignalDetail.IsolatedUid(uid, inner)
        }
        else -> null
    }
}

private fun Parcel.readDetailArg(): SuiDetailArg? = when (readInt()) {
    ARG_RAW -> readString()?.let(SuiDetailArg::Raw)
    ARG_COUNT -> SuiDetailArg.Count(readLong())
    else -> null
}
