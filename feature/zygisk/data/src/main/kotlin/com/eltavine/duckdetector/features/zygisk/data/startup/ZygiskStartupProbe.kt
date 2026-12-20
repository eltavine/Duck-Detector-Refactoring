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

package com.eltavine.duckdetector.features.zygisk.data.startup

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupIoCollector
import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupIoCounters
import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupIoSample
import com.eltavine.duckdetector.features.zygisk.domain.StartupPair
import com.eltavine.duckdetector.features.zygisk.domain.StartupReading
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupIo

internal suspend fun collectStartupIo(context: Context): ZygiskStartupIo =
    StartupIoCollector(context).collect().toZygiskStartupIo(
        Build.FINGERPRINT, context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
    )

internal fun StartupIoSample.toZygiskStartupIo(fingerprint: String, debuggable: Boolean): ZygiskStartupIo =
    ZygiskStartupIo(
        pairs = pairs.map { StartupPair(it.ordinary.reading(), it.isolated.reading()) },
        error = error,
        supported = supported,
        reference = if (supported && error == null) startupReference(fingerprint, kernel, debuggable) else null,
    )

private fun StartupIoCounters.reading(): StartupReading = StartupReading(syscr, syscw, wchar, nameBytes)
