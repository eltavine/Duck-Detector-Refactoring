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

import com.eltavine.duckdetector.core.platform.PlatformFailureName
import android.content.Context
import com.eltavine.duckdetector.features.sui.domain.SuiFixedLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup

/** Passive deployment evidence, not a claim that an active server grants privileges. */
internal object SuiArtifactProbes {
    internal fun isSpecificPath(raw: String): Boolean =
        SuiRules.isSpecificPath(raw.removeSuffix(" (deleted)"))

    fun collect(context: Context, onRow: (SuiSignal) -> Unit = {}): List<SuiSignal> {
        val rows = mutableListOf<SuiSignal>()
        fun emit(group: SuiSignalGroup, label: SuiSignalLabel, block: () -> SuiSignal) {
            val row = safely(label, block).copy(
                label = label.canonical(),
                labelSemantics = label,
                group = group,
            )
            rows += row
            onRow(row)
        }
        emit(SuiSignalGroup.MOUNTS, fixedLabel(SuiFixedLabel.MOUNTINFO)) { SuiProbes.mount() }
        for (rule in SuiRules.fixedPaths) {
            emit(SuiSignalGroup.FILES, SuiSignalLabel.RulePath(rule.path)) {
                SuiRules.classifyPath(rule, NativePathProbe.sample(rule.path),
                    NativePathProbe.sample(rule.control)).toSignal()
            }
        }
        emit(SuiSignalGroup.PROCESS, fixedLabel(SuiFixedLabel.PROCESS_MAPPINGS)) { ExtendedCollector.ownMaps().toSignal() }
        emit(SuiSignalGroup.PROCESS, fixedLabel(SuiFixedLabel.FILE_DESCRIPTORS)) { ExtendedCollector.ownFdLinks().toSignal() }
        emit(SuiSignalGroup.MOUNTS, fixedLabel(SuiFixedLabel.MOUNT_TABLE)) { ExtendedCollector.ownMounts().toSignal() }
        emit(SuiSignalGroup.ENVIRONMENT, fixedLabel(SuiFixedLabel.SELINUX_CONTEXT)) { ExtendedCollector.ownSelinuxContext().toSignal() }
        emit(SuiSignalGroup.PACKAGES, fixedLabel(SuiFixedLabel.SUI_MANAGER)) { ExtendedCollector.managerPackage(context).toSignal() }
        return rows
    }

    private fun safely(label: SuiSignalLabel, block: () -> SuiSignal): SuiSignal = try {
        block()
    } catch (failure: Exception) {
        typedSignal(label, rawDetail(PlatformFailureName.of(failure)), SuiSignalState.UNAVAILABLE)
    } catch (failure: LinkageError) {
        typedSignal(label, rawDetail(PlatformFailureName.of(failure)), SuiSignalState.UNAVAILABLE)
    }

}
