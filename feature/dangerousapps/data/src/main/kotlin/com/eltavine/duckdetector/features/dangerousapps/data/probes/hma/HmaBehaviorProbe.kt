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

package com.eltavine.duckdetector.features.dangerousapps.data.probes.hma

import android.content.Context
import android.os.Build
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaAppendedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBehaviorCheck
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBehaviorPolicy
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaTargetScopeDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidEvidenceCorrelation
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUnsupportedApiDetail

class HmaBehaviorProbe(context: Context) {
    private val context = context.applicationContext
    private val control = PackageControl(this.context)

    suspend fun run(
        packages: List<String>,
        visibility: DangerousPackageVisibility,
        corroboratedPackages: Set<String> = emptySet(),
    ): List<HmaBehaviorCheck> {
        // Hidden flag and final-receiver semantics were checked against AOSP 10, 14, 16 and 17.
        if (Build.VERSION.SDK_INT !in 29..37) {
            val explanation = HmaUnsupportedApiDetail(Build.VERSION.SDK_INT)
            return HmaCheckKind.entries.map {
                HmaBehaviorCheck(it, HmaCheckState.UNSUPPORTED, explanation.english(), explanation = explanation)
            }
        }
        val ordered = HmaBehaviorPolicy.targetOrder(packages, corroboratedPackages)
        val selected = ordered.take(MAX_EXCEPTION_TARGETS)
        val platform = HmaPlatformCalls(context)
        val exceptions = HmaExceptionProbe()
        val exceptionResults = listOf(
            exceptions.run(HmaCheckKind.BROADCAST_CROSS_USER, context.packageName, selected, platform::crossUserBroadcast),
            exceptions.run(HmaCheckKind.PACKAGE_INFO_EXCEPTION, context.packageName, selected, platform::packageInfo),
            exceptions.run(HmaCheckKind.APPLICATION_INFO_EXCEPTION, context.packageName, selected, platform::applicationInfo),
        )
        // Permission anomalies prioritize the callback budget without being counted as independent evidence.
        val callbackTargets = HmaBehaviorPolicy.targetOrder(ordered,
            corroboratedPackages + exceptionResults.flatMap { it.packages }).take(MAX_CALLBACK_TARGETS)
        val uidCalls = HmaPackageManagerBinder()
        val results = control.run() + exceptionResults +
            HmaBroadcastResultProbe(context, platform).run(callbackTargets) +
            HmaInputMethodVisibilityProbe(context).run(visibility) +
            HmaUidVisibilityProbe(context, calls = uidCalls).run(visibility) +
            HmaUidPermissionProbe(context, uidCalls).run(visibility) + HmaSeccompUidProbe().run()
        return HmaUidEvidenceCorrelation.annotate(results).map { result ->
            val evaluated = when (result.kind) {
                HmaCheckKind.BROADCAST_RESULT_TO, HmaCheckKind.BROADCAST_RESULT_COMPLETION -> callbackTargets.size
                else -> selected.size
            }
            val unchanged = result.kind == HmaCheckKind.SERVICE_STACK ||
                result.kind == HmaCheckKind.ABSENT_PACKAGE_CONTROL ||
                result.kind == HmaCheckKind.UID_TASK_VISIBILITY ||
                result.kind == HmaCheckKind.SECCOMP_UID_FILTER ||
                result.kind == HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY ||
                result.kind == HmaCheckKind.UID_PERMISSION_VISIBILITY
            if (unchanged) result else {
                val scope = HmaTargetScopeDetail(Build.VERSION.SDK_INT, evaluated, ordered.size)
                result.copy(
                    state = if (ordered.size > evaluated && result.state == HmaCheckState.CONSISTENT)
                        HmaCheckState.PARTIAL else result.state,
                    detail = "${result.detail} ${scope.english()}",
                    explanation = result.explanation?.let { HmaAppendedDetail(it, scope) },
                )
            }
        }
    }

    private companion object {
        const val MAX_EXCEPTION_TARGETS = 128
        const val MAX_CALLBACK_TARGETS = 128
    }
}
