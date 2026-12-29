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

import com.eltavine.duckdetector.features.selinux.data.text.argNested
import com.eltavine.duckdetector.features.selinux.data.text.argRaw
import com.eltavine.duckdetector.features.selinux.data.text.uiMsg
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditEvidence
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey

internal data class AuditResidueRule(
    val path: String,
    val label: String,
    val labelKey: SelinuxRowsCopyKey,
    val detail: String,
    val detailKey: SelinuxRowsCopyKey,
    val strongSignal: Boolean = false,
)

internal val AUDITPATCH_RESIDUE_RULES = listOf(
    AuditResidueRule(
        path = "/data/adb/modules/auditpatch",
        label = "Module directory",
        labelKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_MODULE_DIRECTORY,
        detail = "Common Magisk or Zygisk module path for ZN-AuditPatch.",
        detailKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_MODULE_DIRECTORY,
        strongSignal = true,
    ),
    AuditResidueRule(
        path = "/data/adb/modules_update/auditpatch",
        label = "Pending module update",
        labelKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_PENDING_MODULE_UPDATE,
        detail = "Auditpatch module staged for activation.",
        detailKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_PENDING_MODULE_UPDATE,
        strongSignal = true,
    ),
    AuditResidueRule(
        path = "/data/adb/modules/auditpatch/module.prop",
        label = "Module metadata",
        labelKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_MODULE_METADATA,
        detail = "Module metadata for auditpatch.",
        detailKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_MODULE_METADATA,
        strongSignal = true,
    ),
    AuditResidueRule(
        path = "/data/adb/modules/auditpatch/zn_modules.txt",
        label = "ZN target list",
        labelKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_ZN_TARGET_LIST,
        detail = "ZN target list that points the module at logd.",
        detailKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_ZN_TARGET_LIST,
        strongSignal = true,
    ),
    AuditResidueRule(
        path = "/data/adb/modules/auditpatch/service.sh",
        label = "Service script",
        labelKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_SERVICE_SCRIPT,
        detail = "Boot script that restarts logd after boot.",
        detailKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_SERVICE_SCRIPT,
    ),
    AuditResidueRule(
        path = "/data/adb/modules/auditpatch/sepolicy.rule",
        label = "SEPolicy patch",
        labelKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_SEPOLICY_PATCH,
        detail = "Policy rule shipped with auditpatch residue.",
        detailKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_SEPOLICY_PATCH,
    ),
    AuditResidueRule(
        path = "/data/adb/modules/auditpatch/lib/arm64/libauditpatch.so",
        label = "ARM64 native hook",
        labelKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_ARM64_NATIVE_HOOK,
        detail = "Native hook library injected into logd.",
        detailKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_NATIVE_HOOK,
        strongSignal = true,
    ),
    AuditResidueRule(
        path = "/data/adb/modules/auditpatch/lib/x64/libauditpatch.so",
        label = "x64 native hook",
        labelKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_X64_NATIVE_HOOK,
        detail = "Native hook library injected into logd.",
        detailKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_NATIVE_HOOK,
        strongSignal = true,
    ),
)

internal fun residueEvidence(
    rule: AuditResidueRule,
    contentSummary: String?,
): SelinuxAuditEvidence = SelinuxAuditEvidence(
    label = rule.label,
    value = rule.path,
    detail = contentSummary ?: rule.detail,
    strongSignal = rule.strongSignal,
    labelCopy = uiMsg(rule.labelKey),
    detailCopy = if (contentSummary == null) {
        uiMsg(
            SelinuxRowsCopyKey.AUDIT_RESIDUE_PATH_DETAIL_TEMPLATE,
            argRaw(rule.path),
            argNested(uiMsg(rule.detailKey)),
        )
    } else {
        null
    },
)
