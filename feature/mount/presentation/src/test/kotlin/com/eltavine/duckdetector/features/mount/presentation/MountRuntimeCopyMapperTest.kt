/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */
package com.eltavine.duckdetector.features.mount.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.mount.domain.*
import com.eltavine.duckdetector.features.mount.presentation.copy.MountCopyKey as Key
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MountRuntimeCopyMapperTest {
    private val findings = MountFindingCopyMapper()
    private val methods = MountMethodCopyMapper(findings)

    @Test
    fun `every finding value kind has a copy key and maps to a message`() {
        for (kind in MountFindingValueKind.entries) {
            val key = Key.entries.firstOrNull { it.name == "VALUE_${kind.name}" }
            assertNotNull("missing copy key for $kind", key)
            assertEquals(UiText.Message(key!!), findings.value(finding(valueKind = kind)))
        }
    }

    @Test
    fun `every finding label kind has a copy key and ignores producer prose`() {
        for (kind in MountFindingKind.entries) {
            val key = Key.entries.firstOrNull { it.name == "FINDING_${kind.name}" }
            assertNotNull("missing copy key for $kind", key)
            assertEquals(UiText.Message(key!!), findings.label(kind))
        }
    }

    @Test
    fun `fixed finding explanations use templates and ignore raw producer prose`() {
        assertEquals(msg(Key.FINDING_DETAIL_ANONYMOUS_DEVICE_FALLBACK),
            findings.detail(finding(detailKind = MountFindingDetailKind.ANONYMOUS_DEVICE_FALLBACK)))
        assertEquals(msg(Key.FINDING_DETAIL_INIT_NAMESPACE_SCOPE),
            findings.detail(finding(detailKind = MountFindingDetailKind.INIT_NAMESPACE_SCOPE)))
        assertEquals(msg(Key.FINDING_DETAIL_OVERLAYFS_KERNEL_SUPPORT),
            findings.detail(finding(detailKind = MountFindingDetailKind.OVERLAYFS_KERNEL_SUPPORT)))
        assertEquals(
            msg(Key.FINDING_DETAIL_PERMISSION_COVERAGE, lit("3"), lit("4"), lit("1")),
            findings.detail(finding(detailKind = MountFindingDetailKind.PERMISSION_COVERAGE,
                copyArgs = listOf("3", "4", "1"))),
        )
        assertEquals(
            msg(Key.FINDING_DETAIL_PRELOAD_MNT_STRINGS_STATUS, lit("0"), lit("0")),
            findings.detail(finding(detailKind = MountFindingDetailKind.PRELOAD_MNT_STRINGS_STATUS,
                copyArgs = listOf("0", "0"))),
        )
        assertEquals(
            msg(Key.FINDING_DETAIL_PRELOAD_MNT_STRINGS_STATUS_PARTITION_ABSENT, lit("2"), lit("13")),
            findings.detail(finding(
                detailKind = MountFindingDetailKind.PRELOAD_MNT_STRINGS_STATUS_PARTITION_ABSENT,
                copyArgs = listOf("2", "13"),
            )),
        )
        val physical = listOf("Source=startup preload", "source=tmpfs", "target=/dev/block", "fs=overlay")
        assertEquals(
            msg(Key.FINDING_DETAIL_PRELOAD_LIVE_MOUNT, *physical.map(::lit).toTypedArray()),
            findings.detail(finding(detailKind = MountFindingDetailKind.PRELOAD_LIVE_MOUNT, copyArgs = physical)),
        )
        assertEquals(
            msg(Key.FINDING_DETAIL_PRELOAD_MOUNT_ID, lit("Source=startup preload")),
            findings.detail(finding(detailKind = MountFindingDetailKind.PRELOAD_MOUNT_ID,
                copyArgs = listOf("Source=startup preload"))),
        )
        assertEquals(
            msg(
                Key.FINDING_DETAIL_MERGED_STARTUP_ONLY,
                TextArg.Nested(msg(Key.FINDING_DETAIL_PRELOAD_MOUNT_ID, lit("Source=startup preload"))),
            ),
            findings.detail(finding(detailKind = MountFindingDetailKind.MERGED_MOUNT_ID_STARTUP_ONLY,
                copyArgs = listOf("Source=startup preload"))),
        )
        val runtime = msg(
            Key.FINDING_DETAIL_PART_JOIN,
            TextArg.Nested(msg(Key.FINDING_DETAIL_RUNTIME_ITEM, lit("runtime-1"))),
            TextArg.Nested(msg(Key.FINDING_DETAIL_RUNTIME_ITEM, lit("runtime-2"))),
        )
        assertEquals(
            runtime,
            findings.detail(finding(detailKind = MountFindingDetailKind.MERGED_MOUNT_ID_MULTIPLE,
                copyArgs = listOf("runtime-1", "runtime-2"))),
        )
        val startup = msg(
            Key.FINDING_DETAIL_MERGED_STARTUP_ONLY,
            TextArg.Nested(msg(Key.FINDING_DETAIL_PRELOAD_MOUNT_ID, lit("startup-raw"))),
        )
        assertEquals(
            msg(Key.FINDING_DETAIL_MERGED_STARTUP_RUNTIME, TextArg.Nested(startup), TextArg.Nested(runtime)),
            findings.detail(finding(detailKind = MountFindingDetailKind.MERGED_MOUNT_ID_STARTUP_RUNTIME,
                copyArgs = listOf("startup-raw", "runtime-1", "runtime-2"))),
        )
    }

    @Test
    fun `shell tmp view detail nests the localized access state`() {
        val states = listOf(
            MountFindingKind.SHELL_TMP_VIEW_MISSING to Key.FINDING_STATE_MISSING,
            MountFindingKind.SHELL_TMP_VIEW_DENIED to Key.FINDING_STATE_DENIED,
            MountFindingKind.SHELL_TMP_VIEW_ERROR to Key.FINDING_STATE_UNAVAILABLE,
            MountFindingKind.SHELL_TMP_API_MISMATCH_ACCESSIBLE to Key.FINDING_STATE_ACCESSIBLE,
        )
        for ((kind, state) in states) {
            val detailKind = if (kind == MountFindingKind.SHELL_TMP_VIEW_MISSING ||
                kind == MountFindingKind.SHELL_TMP_VIEW_DENIED || kind == MountFindingKind.SHELL_TMP_VIEW_ERROR
            ) MountFindingDetailKind.SHELL_TMP_VIEW else MountFindingDetailKind.SHELL_TMP_API_MISMATCH_ACCESSIBLE
            val args = if (detailKind == MountFindingDetailKind.SHELL_TMP_VIEW) listOf("/proc", "/data/local/tmp")
            else listOf("/data/local/tmp", "true", "false")
            val key = if (detailKind == MountFindingDetailKind.SHELL_TMP_VIEW) Key.FINDING_DETAIL_SHELL_TMP_VIEW
            else Key.FINDING_DETAIL_SHELL_TMP_API_MISMATCH_ACCESSIBLE
            val expectedArgs = if (detailKind == MountFindingDetailKind.SHELL_TMP_VIEW) {
                listOf<TextArg>(lit(args[0]), lit(args[1]), TextArg.Nested(msg(state)))
            } else {
                args.map(::lit)
            }
            assertEquals(UiText.Message(key, expectedArgs),
                findings.detail(finding(kind = kind, detailKind = detailKind, copyArgs = args)))
        }
        assertEquals(
            msg(Key.FINDING_DETAIL_SHELL_TMP_API_MISMATCH_STATE,
                TextArg.Nested(msg(Key.FINDING_STATE_DENIED)), lit("/tmp/a"), lit("true"), lit("false")),
            findings.detail(finding(kind = MountFindingKind.SHELL_TMP_API_MISMATCH_DENIED,
                detailKind = MountFindingDetailKind.SHELL_TMP_API_MISMATCH_STATE,
                copyArgs = listOf("/tmp/a", "true", "false"))),
        )
    }

    @Test
    fun `native fixed statuses and explanations use feature copy while evidence stays literal`() {
        val fixedDetails = mapOf(
            MountFindingDetailKind.DATA_ADB_ACCESS to Key.FINDING_DETAIL_DATA_ADB_ACCESS,
            MountFindingDetailKind.NAMESPACE_MATCHES to Key.FINDING_DETAIL_NAMESPACE_MATCHES,
            MountFindingDetailKind.MOUNT_CONSISTENCY_READLINK to Key.FINDING_DETAIL_MOUNT_CONSISTENCY_READLINK,
            MountFindingDetailKind.MOUNT_CONSISTENCY_COMPARE to Key.FINDING_DETAIL_MOUNT_CONSISTENCY_COMPARE,
            MountFindingDetailKind.MOUNT_CONSISTENCY_PARTIAL to Key.FINDING_DETAIL_MOUNT_CONSISTENCY_PARTIAL,
            MountFindingDetailKind.MOUNT_CONSISTENCY_OVERLAY to Key.FINDING_DETAIL_MOUNT_CONSISTENCY_OVERLAY,
            MountFindingDetailKind.ROOT_MOUNT_PROPAGATION_PRIVATE to
                Key.FINDING_DETAIL_ROOT_MOUNT_PROPAGATION_PRIVATE,
            MountFindingDetailKind.MOUNT_ID_COVERAGE_UNAVAILABLE to
                Key.FINDING_DETAIL_MOUNT_ID_COVERAGE_UNAVAILABLE,
            MountFindingDetailKind.DEBUG_RAMDISK_DEVICE to Key.FINDING_DETAIL_DEBUG_RAMDISK_DEVICE,
        )
        for ((kind, key) in fixedDetails) {
            assertEquals(msg(key), findings.detail(finding(detailKind = kind)))
        }
        val templates = mapOf(
            MountFindingDetailKind.SYSTEM_FILESYSTEM_OVERLAY to Key.FINDING_DETAIL_SYSTEM_FILESYSTEM_OVERLAY,
            MountFindingDetailKind.SYSTEM_TMPFS to Key.FINDING_DETAIL_SYSTEM_TMPFS,
            MountFindingDetailKind.STATX_MOUNT_ROOT to Key.FINDING_DETAIL_STATX_MOUNT_ROOT,
        )
        for ((kind, key) in templates) {
            assertEquals(msg(key, lit("/system/bin")),
                findings.detail(finding(detailKind = kind, copyArgs = listOf("/system/bin"))))
            assertEquals(UiText.Literal("raw detail"), findings.detail(finding(detailKind = kind)))
        }
        assertEquals(UiText.Literal("raw path evidence"),
            findings.detail(finding(detail = "raw path evidence")))
        assertEquals(msg(Key.FINDING_STATX_MOUNT_ID_OBSERVATION),
            findings.label(MountFindingKind.STATX_MOUNT_ID_OBSERVATION))
    }

    @Test
    fun `missing template arguments fall back to raw detail instead of wrong copy`() {
        assertEquals(UiText.Literal("raw detail"),
            findings.detail(finding(detailKind = MountFindingDetailKind.PRELOAD_LIVE_MOUNT)))
        assertEquals(UiText.Message(Key.NAMESPACE_ASSESSMENT_NA),
            findings.detail(finding(detailKind = MountFindingDetailKind.ZYGOTE_NAMESPACE_ASSESSMENT)))
    }

    @Test
    fun `namespace assessments and unverified reasons map to typed copy`() {
        assertEquals(msg(Key.NAMESPACE_ASSESSMENT_LIKELY_INIT),
            findings.namespaceAssessment(MountZygoteNextNamespaceAssessment.LIKELY_INIT, emptyList()))
        assertEquals(msg(Key.NAMESPACE_ASSESSMENT_PRIVATE_ANOMALY),
            findings.namespaceAssessment(MountZygoteNextNamespaceAssessment.PRIVATE_ANOMALY, emptyList()))
        assertEquals(msg(Key.NAMESPACE_ASSESSMENT_INCONSISTENT),
            findings.namespaceAssessment(MountZygoteNextNamespaceAssessment.INCONSISTENT, emptyList()))
        assertEquals(msg(Key.NAMESPACE_ASSESSMENT_NA), findings.namespaceAssessment(null, emptyList()))
        assertEquals(
            msg(Key.NAMESPACE_ASSESSMENT_UNVERIFIED, TextArg.Nested(msg(Key.NAMESPACE_ASSESSMENT_UNVERIFIED_NONE))),
            findings.namespaceAssessment(MountZygoteNextNamespaceAssessment.UNVERIFIED, emptyList()),
        )
        val expected = mapOf(
            MountNamespaceCoverageReason.ROUTE_NOT_VALIDATED to Key.NAMESPACE_REASON_ROUTE,
            MountNamespaceCoverageReason.IDENTITIES_MISSING_OR_EQUAL to Key.NAMESPACE_REASON_IDENTITIES,
            MountNamespaceCoverageReason.NATIVE_ROOT_NOT_SHARED_NON_SLAVE to Key.NAMESPACE_REASON_NATIVE_ROOT,
            MountNamespaceCoverageReason.CLASSIC_ROOT_NOT_SLAVE_NON_SHARED to Key.NAMESPACE_REASON_CLASSIC_ROOT,
            MountNamespaceCoverageReason.RECORD_COUNT_TOO_SMALL to Key.NAMESPACE_REASON_COUNTS,
            MountNamespaceCoverageReason.TOO_FEW_COMMON_ANCHORS to Key.NAMESPACE_REASON_ANCHORS,
            MountNamespaceCoverageReason.ANCHORS_NOT_OLDER to Key.NAMESPACE_REASON_NOT_OLDER,
        )
        for (reason in MountNamespaceCoverageReason.entries) {
            val key = expected.getValue(reason)
            val text = msg(Key.NAMESPACE_ASSESSMENT_UNVERIFIED, TextArg.Nested(msg(key)))
            assertEquals(text, findings.namespaceAssessment(MountZygoteNextNamespaceAssessment.UNVERIFIED,
                listOf(reason)))
            assertEquals(text, findings.detail(finding(
                detailKind = MountFindingDetailKind.ZYGOTE_NAMESPACE_ASSESSMENT,
                assessment = MountZygoteNextNamespaceAssessment.UNVERIFIED, reasons = listOf(reason),
            )))
        }
        val joined = msg(Key.NAMESPACE_REASON_JOIN,
            TextArg.Nested(msg(Key.NAMESPACE_REASON_ROUTE)),
            TextArg.Nested(msg(Key.NAMESPACE_REASON_ANCHORS)))
        assertEquals(
            msg(Key.NAMESPACE_ASSESSMENT_UNVERIFIED, TextArg.Nested(joined)),
            findings.namespaceAssessment(MountZygoteNextNamespaceAssessment.UNVERIFIED,
                listOf(MountNamespaceCoverageReason.ROUTE_NOT_VALIDATED,
                    MountNamespaceCoverageReason.TOO_FEW_COMMON_ANCHORS)),
        )
    }

    @Test
    fun `zygote ready method nests localized assessment before its eight evidence args`() {
        val raw = listOf("main=shared", "main=12", "main=30", "main=41",
            "isolated=private", "isolated=9", "isolated=14", "isolated=22")
        val result = method(MountMethodKind.ZYGOTE_NEXT, MountMethodDetailKind.ZYGOTE_READY)
            .copy(copyArgs = raw, namespaceAssessment = MountZygoteNextNamespaceAssessment.UNVERIFIED,
                namespaceReasons = listOf(MountNamespaceCoverageReason.ROUTE_NOT_VALIDATED))
        val assessment = msg(Key.NAMESPACE_ASSESSMENT_UNVERIFIED,
            TextArg.Nested(msg(Key.NAMESPACE_REASON_ROUTE)))
        val expected = msg(Key.METHOD_DETAIL_ZYGOTE_READY, TextArg.Nested(assessment),
            *raw.map(::lit).toTypedArray())
        assertEquals(expected, methods.detail(result))
    }

    @Test
    fun `fixed method details map to typed copy while pending and raw stay distinct`() {
        val fixed = mapOf(
            MountMethodKind.STARTUP_PRELOAD to Key.METHOD_DETAIL_STARTUP,
            MountMethodKind.ZYGOTE_NEXT to Key.METHOD_DETAIL_ZYGOTE_PENDING,
            MountMethodKind.PATH_PROBES to Key.METHOD_DETAIL_PATH,
            MountMethodKind.PROC_MOUNTS to Key.METHOD_DETAIL_MOUNTS,
            MountMethodKind.PROC_MAPS to Key.METHOD_DETAIL_MAPS,
            MountMethodKind.PROC_MOUNTINFO to Key.METHOD_DETAIL_MOUNTINFO,
            MountMethodKind.FILESYSTEM_PROBES to Key.METHOD_DETAIL_FILESYSTEM,
            MountMethodKind.STATX_CROSS_CHECK to Key.METHOD_DETAIL_STATX,
        )
        for ((kind, key) in fixed) {
            assertEquals(UiText.Message(key), methods.detail(method(kind, MountMethodDetailKind.FIXED)))
        }
        assertEquals(
            msg(Key.METHOD_DETAIL_SHELL_TMP, lit("raw shell evidence")),
            methods.detail(method(MountMethodKind.SHELL_TMP, MountMethodDetailKind.FIXED)
                .copy(copyArgs = listOf("raw shell evidence"))),
        )
        assertEquals(UiText.Message(Key.METHOD_DETAIL_ANONYMOUS_FALLBACK),
            methods.detail(method(MountMethodKind.ANONYMOUS_DEVICE, MountMethodDetailKind.ANONYMOUS_FALLBACK)))
        assertEquals(UiText.Literal("raw producer prose"),
            methods.detail(method(MountMethodKind.SHELL_TMP, MountMethodDetailKind.RAW)))
        val anonymousParts = method(MountMethodKind.ANONYMOUS_DEVICE, MountMethodDetailKind.RAW)
            .copy(copyDetail = MountCopyPart.Fixed(MountCopyPartKind.ANON_LIMITS))
        assertEquals(UiText.Message(Key.PART_ANON_LIMITS), methods.detail(anonymousParts))
        val shortZygote = method(MountMethodKind.ZYGOTE_NEXT, MountMethodDetailKind.ZYGOTE_READY)
            .copy(copyArgs = listOf("only-one"))
        assertEquals(UiText.Literal("raw producer prose"), methods.detail(shortZygote))
    }

    @Test
    fun `failed report fallbacks are typed while producer exception stays literal`() {
        val base = MountReport.loading().copy(stage = MountStage.FAILED)
        assertEquals(UiText.Literal("open /proc failed"),
            findings.failureMessage(base.copy(failureKind = MountFailureKind.MESSAGE,
                errorMessage = "open /proc failed")))
        assertEquals(UiText.Message(Key.FAILURE_SCAN),
            findings.failureMessage(base.copy(failureKind = MountFailureKind.SCAN_FAILED)))
        assertEquals(UiText.Message(Key.FAILURE_SNAPSHOT),
            findings.failureMessage(base.copy(failureKind = MountFailureKind.SNAPSHOT_FAILED)))
        assertEquals(UiText.Message(Key.FAILURE_NATIVE_UNAVAILABLE),
            findings.failureMessage(base.copy(failureKind = MountFailureKind.SNAPSHOT_UNAVAILABLE)))
        val detail = base.copy(failureKind = MountFailureKind.SNAPSHOT_UNAVAILABLE, failureDetail = "dlopen failed")
        assertEquals(msg(Key.FAILURE_NATIVE_UNAVAILABLE_DETAIL, lit("dlopen failed")),
            findings.failureMessage(detail))
        val card = MountCardCopyMapper().map(detail)
        assertEquals(msg(Key.FAILURE_NATIVE_UNAVAILABLE_DETAIL, lit("dlopen failed")), card.summary)
        assertEquals(card.summary, card.impactItems.single().text)
    }

    @Test
    fun `card rows carry typed finding values and fixed explanations`() {
        val view = finding(
            kind = MountFindingKind.SHELL_TMP_VIEW_MISSING, value = "Missing",
            valueKind = MountFindingValueKind.MISSING, detailKind = MountFindingDetailKind.SHELL_TMP_VIEW,
            copyArgs = listOf("/proc", "/data/local/tmp"),
        )
        val copy = MountCardCopyMapper().map(MountReport.loading().copy(stage = MountStage.READY,
            findings = listOf(view)))
        val row = copy.runtimeRows.single()
        assertEquals(UiText.Message(Key.VALUE_MISSING), row.value)
        assertEquals(
            msg(Key.FINDING_DETAIL_SHELL_TMP_VIEW, lit("/proc"), lit("/data/local/tmp"),
                TextArg.Nested(msg(Key.FINDING_STATE_MISSING))),
            row.detail,
        )
        assertTrue(row.detail is UiText.Message)
    }

    private fun method(kind: MountMethodKind, detailKind: MountMethodDetailKind) = MountMethodResult(
        label = "raw producer label", summary = "raw producer summary",
        outcome = MountMethodOutcome.WARNING, detail = "raw producer prose",
        kind = kind, detailKind = detailKind,
    )

    private fun finding(
        kind: MountFindingKind? = null,
        value: String = "raw value",
        valueKind: MountFindingValueKind? = null,
        detail: String? = "raw detail",
        detailKind: MountFindingDetailKind? = null,
        copyArgs: List<String> = emptyList(),
        assessment: MountZygoteNextNamespaceAssessment? = null,
        reasons: List<MountNamespaceCoverageReason> = emptyList(),
    ) = MountFinding(
        id = "test.id", label = "raw producer label", value = value, group = MountFindingGroup.RUNTIME,
        severity = MountFindingSeverity.INFO, detail = detail, kind = kind, copyArgs = copyArgs,
        valueKind = valueKind, detailKind = detailKind, namespaceAssessment = assessment,
        namespaceCoverageReasons = reasons,
    )

    private fun msg(key: Key, vararg args: TextArg): UiText = UiText.Message(key, args.toList())
    private fun lit(value: String): TextArg = TextArg.Literal(value)
}
