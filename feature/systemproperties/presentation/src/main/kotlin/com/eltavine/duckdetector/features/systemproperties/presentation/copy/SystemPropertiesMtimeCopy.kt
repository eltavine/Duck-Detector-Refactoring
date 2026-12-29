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

package com.eltavine.duckdetector.features.systemproperties.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.systemproperties.domain.PropertyAreaMtime
import java.time.DateTimeException
import java.time.Instant
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey as Key
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyText as Text

internal fun propertyAreaMtimeRowCopy(mtimes: List<PropertyAreaMtime>): SystemPropertiesRowCopy {
    val recorded = mtimes.count { it is PropertyAreaMtime.Recorded }
    val value = when {
        recorded == 0 -> Text.message(Key.MTIME_VALUE_UNAVAILABLE)
        recorded == mtimes.size -> Text.message(Key.MTIME_VALUE_ALL, Text.count(recorded))
        else -> Text.message(Key.MTIME_VALUE_PARTIAL, Text.count(recorded), Text.count(mtimes.size))
    }
    val lines = mtimes.map(::mtimeLine) + Text.message(Key.MTIME_NOTE)
    return SystemPropertiesRowCopy(
        label = Text.message(Key.METHOD_PROPERTY_AREA_MTIMES),
        value = value,
        status = DetectorStatus.info(InfoKind.SUPPORT),
        detail = Text.joinLines(lines),
        detailMonospace = true,
    )
}

private fun mtimeLine(mtime: PropertyAreaMtime): UiText {
    val observed = when (mtime) {
        is PropertyAreaMtime.Recorded -> utcTimestamp(mtime.epochSeconds, mtime.nanoseconds)
        is PropertyAreaMtime.StatFailed -> Text.message(Key.MTIME_LSTAT_FAILED, Text.rawArg(mtime.errno))
        is PropertyAreaMtime.NotRegularFile -> Text.message(Key.MTIME_NOT_REGULAR_FILE)
    }
    return Text.message(Key.SHARED_SOURCE_MISMATCH_OBSERVATION, Text.rawArg(mtime.context), Text.nested(observed))
}

private fun utcTimestamp(epochSeconds: Long, nanoseconds: Long): UiText {
    val raw = Text.message(Key.MTIME_OBSERVED_FALLBACK, Text.rawArg(epochSeconds.toString()), Text.rawArg(nanoseconds.toString()))
    return try {
        Text.raw(Instant.ofEpochSecond(epochSeconds, nanoseconds).toString())
    } catch (_: DateTimeException) {
        raw
    } catch (_: ArithmeticException) {
        raw
    }
}
