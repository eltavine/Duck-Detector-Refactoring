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

package com.eltavine.duckdetector.features.nativeroot.data.probes

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.nativeroot.data.native.CgroupProcessLeakNativeEntry
import com.eltavine.duckdetector.features.nativeroot.data.native.CgroupProcessLeakNativePath
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingCopy
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText

private fun message(key: NativeRootCopyId, vararg args: TextArg) = DomainCopyText.Message(key, *args)
private fun text(value: Any?) = DomainCopyArg.Literal(value.toString())

/** Typed counterpart of livenessDetail; the technical evidence list stays literal. */
internal fun CgroupProcessLiveness.livenessCopy(): UiText =
    if (confirmed) {
        message(NativeRootCopyId.CGROUP_LIVENESS_CONFIRMED, DomainCopyArg.Literal(evidence.joinToString()))
    } else {
        message(NativeRootCopyId.CGROUP_LIVENESS_UNCONFIRMED)
    }

/** Maps rule tokens (stable technical identifiers) to typed labels, never display prose. */
internal fun CgroupProcessRule.labelCopy(): UiText = when (token) {
    "lspd", "lsposed" -> message(NativeRootCopyId.CGROUP_LABEL_LSPOSED_COMPANION)
    "zygisk" -> residue("Zygisk")
    "riru" -> residue("Riru")
    "shamiko" -> residue("Shamiko")
    "xposed" -> residue("Xposed")
    ":su:" -> message(NativeRootCopyId.CGROUP_LABEL_ROOT_DOMAIN_CONTEXT)
    "magisk" -> processContext("Magisk")
    "kernelsu" -> processContext("KernelSU")
    "apatch" -> processContext("APatch")
    "unconfined" -> processContext("Unconfined")
    "permissive" -> processContext("Permissive")
    else -> DomainCopyText.Literal(label)
}

private fun residue(name: String) =
    message(NativeRootCopyId.CGROUP_LABEL_RESIDUE_PROCESS, DomainCopyArg.Literal(name))

private fun processContext(name: String) =
    message(NativeRootCopyId.CGROUP_LABEL_PROCESS_CONTEXT, DomainCopyArg.Literal(name))

internal fun cgroupUidMismatchCopy(
    entry: CgroupProcessLeakNativeEntry,
    liveness: CgroupProcessLiveness,
): NativeRootFindingCopy = NativeRootFindingCopy(
    label = message(NativeRootCopyId.FINDING_CGROUP_UID_MISMATCH),
    detail = message(
        NativeRootCopyId.CGROUP_UID_MISMATCH_DETAIL,
        DomainCopyArg.Literal(entry.uidPath),
        text(entry.pid),
        text(entry.cgroupUid),
        text(entry.pid),
        text(entry.procUid ?: -1),
        DomainCopyArg.Nested(liveness.livenessCopy()),
        DomainCopyArg.Literal(entry.describe()),
    ),
)

internal fun cgroupTokenCopy(
    entry: CgroupProcessLeakNativeEntry,
    rule: CgroupProcessRule,
    liveness: CgroupProcessLiveness,
): NativeRootFindingCopy = NativeRootFindingCopy(
    label = rule.labelCopy(),
    detail = message(
        NativeRootCopyId.CGROUP_TOKEN_DETAIL,
        DomainCopyArg.Literal(entry.uidPath),
        DomainCopyArg.Nested(liveness.livenessCopy()),
        DomainCopyArg.Literal(entry.describe()),
    ),
)

internal fun cgroupContextCopy(
    entry: CgroupProcessLeakNativeEntry,
    contextRule: CgroupProcessRule,
    lsposedRootContext: Boolean,
    liveness: CgroupProcessLiveness,
): NativeRootFindingCopy = NativeRootFindingCopy(
    label = if (lsposedRootContext) {
        message(NativeRootCopyId.FINDING_LSPOSED_ROOT_CONTEXT)
    } else {
        contextRule.labelCopy()
    },
    detail = message(
        NativeRootCopyId.CGROUP_CONTEXT_DETAIL,
        text(entry.pid),
        DomainCopyArg.Literal(entry.uidPath),
        DomainCopyArg.Literal(entry.procContext.ifBlank { "<empty>" }),
        DomainCopyArg.Nested(liveness.livenessCopy()),
        DomainCopyArg.Literal(entry.describe()),
    ),
)

internal fun cgroupVisibilityCopy(
    entry: CgroupProcessLeakNativeEntry,
    liveness: CgroupProcessLiveness,
    pathState: CgroupProcessLeakNativePath?,
): NativeRootFindingCopy = NativeRootFindingCopy(
    label = message(NativeRootCopyId.FINDING_CGROUP_VISIBILITY),
    detail = message(
        if (liveness.confirmed) {
            NativeRootCopyId.CGROUP_VISIBILITY_DETAIL_CONFIRMED
        } else {
            NativeRootCopyId.CGROUP_VISIBILITY_DETAIL_UNCONFIRMED
        },
        text(entry.pid),
        DomainCopyArg.Literal(entry.uidPath),
        pathState?.takeIf { it.accessible }?.let {
            DomainCopyArg.Nested(message(NativeRootCopyId.CGROUP_VISIBILITY_PID_COUNT, text(it.pidCount)))
        } ?: DomainCopyArg.Literal(""),
        DomainCopyArg.Nested(liveness.livenessCopy()),
        DomainCopyArg.Literal(entry.describe()),
    ),
)

internal fun cgroupResultCopy(
    pathCheckCount: Int,
    accessiblePathCount: Int,
    processCheckedCount: Int,
    procDeniedCount: Int,
    javaVisiblePathCount: Int,
): UiText = message(
    NativeRootCopyId.CGROUP_RESULT_DETAIL,
    text(pathCheckCount),
    text(accessiblePathCount),
    text(processCheckedCount),
    text(procDeniedCount),
    text(javaVisiblePathCount),
)
