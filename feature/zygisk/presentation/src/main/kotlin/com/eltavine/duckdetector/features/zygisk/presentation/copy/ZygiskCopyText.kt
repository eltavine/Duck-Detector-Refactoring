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

package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.zygisk.domain.ProviderContext
import com.eltavine.duckdetector.features.zygisk.domain.ProviderFamily
import com.eltavine.duckdetector.features.zygisk.domain.ProviderPolicyFailure
import com.eltavine.duckdetector.features.zygisk.domain.ProviderRuleState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapDetailKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSummaryKey
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalGroup
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyState

internal fun text(key: ZygiskCopyKey, vararg args: TextArg): UiText = UiText.Message(key, args.toList())

internal fun plural(key: ZygiskCopyKey, count: Int, vararg args: TextArg): UiText =
    UiText.Plural(key, count.toLong(), args.toList())

internal fun literal(value: String): UiText = UiText.Literal(value)

internal fun nested(value: UiText): TextArg = TextArg.Nested(value)

internal fun raw(value: String): TextArg = TextArg.Literal(value)

internal fun count(value: Int): TextArg = TextArg.Count(value.toLong())

internal fun count(value: Long): TextArg = TextArg.Count(value)

internal fun methodStatus(outcome: ZygiskMethodOutcome): DetectorStatus = when (outcome) {
    ZygiskMethodOutcome.CLEAN -> DetectorStatus.allClear()
    ZygiskMethodOutcome.WARNING -> DetectorStatus.warning()
    ZygiskMethodOutcome.DETECTED -> DetectorStatus.danger()
    ZygiskMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
}

internal fun signalStatus(severity: ZygiskSignalSeverity): DetectorStatus = when (severity) {
    ZygiskSignalSeverity.DANGER -> DetectorStatus.danger()
    ZygiskSignalSeverity.WARNING -> DetectorStatus.warning()
}

internal fun providerFamilyText(family: ProviderFamily): UiText = text(
    when (family) {
        ProviderFamily.MAGISK -> ZygiskCopyKey.PROVIDER_FAMILY_MAGISK
        ProviderFamily.NEXT -> ZygiskCopyKey.PROVIDER_FAMILY_NEXT
        ProviderFamily.RE -> ZygiskCopyKey.PROVIDER_FAMILY_RE
        ProviderFamily.NEO -> ZygiskCopyKey.PROVIDER_FAMILY_NEO
    },
)

internal fun methodLabelText(method: ZygiskMethod): UiText = text(
    when (method) {
        ZygiskMethod.CROSS_PROCESS_FD_TRAP -> ZygiskCopyKey.METHOD_CROSS_PROCESS_FD_TRAP
        ZygiskMethod.NATIVE_SNAPSHOT -> ZygiskCopyKey.METHOD_NATIVE_SNAPSHOT
        ZygiskMethod.LINKER_AND_NAMESPACE -> ZygiskCopyKey.METHOD_LINKER_AND_NAMESPACE
        ZygiskMethod.MAPS_AND_SMAPS -> ZygiskCopyKey.METHOD_MAPS_AND_SMAPS
        ZygiskMethod.THREADS_AND_FDS -> ZygiskCopyKey.METHOD_THREADS_AND_FDS
        ZygiskMethod.SOLIST_ATEXIT_HEAP -> ZygiskCopyKey.METHOD_SOLIST_ATEXIT_HEAP
        ZygiskMethod.ATEXIT_HANDLERS -> ZygiskCopyKey.METHOD_ATEXIT_HANDLERS
        ZygiskMethod.PTHREAD_KEY_DESTRUCTORS -> ZygiskCopyKey.METHOD_PTHREAD_KEY_DESTRUCTORS
        ZygiskMethod.SIMD_STACK_RESIDUE -> ZygiskCopyKey.METHOD_SIMD_STACK_RESIDUE
        ZygiskMethod.STARTUP_READ_DIFF -> ZygiskCopyKey.METHOD_STARTUP_READ_DIFF
        ZygiskMethod.STARTUP_PROCFS_TIMING -> ZygiskCopyKey.METHOD_STARTUP_PROCFS_TIMING
        ZygiskMethod.PROVIDER_STARTUP_IO -> ZygiskCopyKey.METHOD_PROVIDER_STARTUP_IO
        ZygiskMethod.PROVIDER_CONFIGURATION -> ZygiskCopyKey.METHOD_PROVIDER_CONFIGURATION
    },
)

internal fun methodSummaryText(key: ZygiskMethodSummaryKey): UiText = text(
    when (key) {
        ZygiskMethodSummaryKey.CLEAN -> ZygiskCopyKey.METHOD_SUMMARY_CLEAN
        ZygiskMethodSummaryKey.UNAVAILABLE -> ZygiskCopyKey.METHOD_SUMMARY_UNAVAILABLE
        ZygiskMethodSummaryKey.SIGNALS_CAPTURED -> ZygiskCopyKey.METHOD_SUMMARY_SIGNALS_CAPTURED
        ZygiskMethodSummaryKey.BYPASSED -> ZygiskCopyKey.METHOD_SUMMARY_BYPASSED
        ZygiskMethodSummaryKey.ANOMALIES -> ZygiskCopyKey.METHOD_SUMMARY_ANOMALIES
        ZygiskMethodSummaryKey.RESIDUE -> ZygiskCopyKey.METHOD_SUMMARY_RESIDUE
        ZygiskMethodSummaryKey.PARTIAL_COVERAGE -> ZygiskCopyKey.METHOD_SUMMARY_PARTIAL_COVERAGE
        ZygiskMethodSummaryKey.RESIDUE_OBSERVED -> ZygiskCopyKey.METHOD_SUMMARY_RESIDUE_OBSERVED
        ZygiskMethodSummaryKey.DRIFT -> ZygiskCopyKey.METHOD_SUMMARY_DRIFT
        ZygiskMethodSummaryKey.DESCRIPTOR_RESIDUE_OBSERVED ->
            ZygiskCopyKey.METHOD_SUMMARY_DESCRIPTOR_RESIDUE_OBSERVED
        ZygiskMethodSummaryKey.FD_CLOSED_DURING_SPECIALIZATION ->
            ZygiskCopyKey.METHOD_SUMMARY_FD_CLOSED_DURING_SPECIALIZATION
        ZygiskMethodSummaryKey.FD_TRAP_SIGNATURE_MISMATCH ->
            ZygiskCopyKey.METHOD_SUMMARY_FD_TRAP_SIGNATURE_MISMATCH
        ZygiskMethodSummaryKey.FD_DESCRIPTOR_STATE_DRIFT ->
            ZygiskCopyKey.METHOD_SUMMARY_FD_DESCRIPTOR_STATE_DRIFT
        ZygiskMethodSummaryKey.FD_SERVICE_BIND_FAILED -> ZygiskCopyKey.METHOD_SUMMARY_FD_SERVICE_BIND_FAILED
        ZygiskMethodSummaryKey.FD_SERVICE_TIMEOUT -> ZygiskCopyKey.METHOD_SUMMARY_FD_SERVICE_TIMEOUT
        ZygiskMethodSummaryKey.FD_NATIVE_HELPER_UNAVAILABLE ->
            ZygiskCopyKey.METHOD_SUMMARY_FD_NATIVE_HELPER_UNAVAILABLE
        ZygiskMethodSummaryKey.FD_SKIPPED -> ZygiskCopyKey.METHOD_SUMMARY_FD_SKIPPED
        ZygiskMethodSummaryKey.NOT_COLLECTED -> ZygiskCopyKey.METHOD_SUMMARY_NOT_COLLECTED
        ZygiskMethodSummaryKey.EVALUATED -> ZygiskCopyKey.METHOD_SUMMARY_EVALUATED
        ZygiskMethodSummaryKey.UNSUPPORTED -> ZygiskCopyKey.METHOD_SUMMARY_UNSUPPORTED
        ZygiskMethodSummaryKey.PERMISSION_LIMITED -> ZygiskCopyKey.METHOD_SUMMARY_PERMISSION_LIMITED
        ZygiskMethodSummaryKey.BUSY -> ZygiskCopyKey.METHOD_SUMMARY_BUSY
        ZygiskMethodSummaryKey.INVALID_LAYOUT -> ZygiskCopyKey.METHOD_SUMMARY_INVALID_LAYOUT
        ZygiskMethodSummaryKey.PARTIALLY_EVALUATED -> ZygiskCopyKey.METHOD_SUMMARY_PARTIALLY_EVALUATED
        ZygiskMethodSummaryKey.ANCHOR_UNAVAILABLE -> ZygiskCopyKey.METHOD_SUMMARY_ANCHOR_UNAVAILABLE
        ZygiskMethodSummaryKey.LOCATOR_NOT_OBSERVED -> ZygiskCopyKey.METHOD_SUMMARY_LOCATOR_NOT_OBSERVED
        ZygiskMethodSummaryKey.COLLECTED -> ZygiskCopyKey.METHOD_SUMMARY_COLLECTED
        ZygiskMethodSummaryKey.UNCALIBRATED -> ZygiskCopyKey.METHOD_SUMMARY_UNCALIBRATED
        ZygiskMethodSummaryKey.INCONCLUSIVE -> ZygiskCopyKey.METHOD_SUMMARY_INCONCLUSIVE
        ZygiskMethodSummaryKey.NO_MATCH -> ZygiskCopyKey.METHOD_SUMMARY_NO_MATCH
        ZygiskMethodSummaryKey.NAME_RESPONSE -> ZygiskCopyKey.METHOD_SUMMARY_NAME_RESPONSE
        ZygiskMethodSummaryKey.SHORT_WRITES -> ZygiskCopyKey.METHOD_SUMMARY_SHORT_WRITES
        ZygiskMethodSummaryKey.NOT_REQUESTED -> ZygiskCopyKey.METHOD_SUMMARY_NOT_REQUESTED
        ZygiskMethodSummaryKey.LIMITED_COVERAGE -> ZygiskCopyKey.METHOD_SUMMARY_LIMITED_COVERAGE
    },
)

internal fun signalGroupLabel(group: ZygiskSignalGroup): UiText = text(
    when (group) {
        ZygiskSignalGroup.CROSS_PROCESS -> ZygiskCopyKey.SIGNAL_GROUP_CROSS_PROCESS
        ZygiskSignalGroup.RUNTIME -> ZygiskCopyKey.SIGNAL_GROUP_RUNTIME
        ZygiskSignalGroup.LINKER -> ZygiskCopyKey.SIGNAL_GROUP_LINKER
        ZygiskSignalGroup.MAPS -> ZygiskCopyKey.SIGNAL_GROUP_MAPS
        ZygiskSignalGroup.HEAP -> ZygiskCopyKey.SIGNAL_GROUP_HEAP
        ZygiskSignalGroup.THREADS -> ZygiskCopyKey.SIGNAL_GROUP_THREADS
        ZygiskSignalGroup.FD -> ZygiskCopyKey.SIGNAL_GROUP_FD
    },
)

internal fun atexitStateText(state: ZygiskAtexitState): UiText = text(
    when (state) {
        ZygiskAtexitState.NOT_COLLECTED -> ZygiskCopyKey.METHOD_SUMMARY_NOT_COLLECTED
        ZygiskAtexitState.COLLECTED -> ZygiskCopyKey.METHOD_SUMMARY_EVALUATED
        ZygiskAtexitState.UNSUPPORTED -> ZygiskCopyKey.METHOD_SUMMARY_UNSUPPORTED
        ZygiskAtexitState.UNAVAILABLE -> ZygiskCopyKey.METHOD_SUMMARY_UNAVAILABLE
        ZygiskAtexitState.PERMISSION_DENIED -> ZygiskCopyKey.METHOD_SUMMARY_PERMISSION_LIMITED
        ZygiskAtexitState.BUSY -> ZygiskCopyKey.METHOD_SUMMARY_BUSY
        ZygiskAtexitState.INVALID -> ZygiskCopyKey.METHOD_SUMMARY_INVALID_LAYOUT
        ZygiskAtexitState.PARTIAL -> ZygiskCopyKey.METHOD_SUMMARY_PARTIALLY_EVALUATED
    },
)

internal fun pthreadStateText(state: ZygiskPthreadKeyState): UiText = text(
    when (state) {
        ZygiskPthreadKeyState.NOT_COLLECTED -> ZygiskCopyKey.METHOD_SUMMARY_NOT_COLLECTED
        ZygiskPthreadKeyState.COLLECTED -> ZygiskCopyKey.METHOD_SUMMARY_EVALUATED
        ZygiskPthreadKeyState.UNSUPPORTED -> ZygiskCopyKey.METHOD_SUMMARY_UNSUPPORTED
        ZygiskPthreadKeyState.UNAVAILABLE -> ZygiskCopyKey.METHOD_SUMMARY_UNAVAILABLE
        ZygiskPthreadKeyState.PERMISSION_DENIED -> ZygiskCopyKey.METHOD_SUMMARY_PERMISSION_LIMITED
        ZygiskPthreadKeyState.INVALID -> ZygiskCopyKey.METHOD_SUMMARY_INVALID_LAYOUT
        ZygiskPthreadKeyState.PARTIAL -> ZygiskCopyKey.METHOD_SUMMARY_PARTIALLY_EVALUATED
    },
)

internal fun simdStateText(state: ZygiskSimdStackState): UiText = text(
    when (state) {
        ZygiskSimdStackState.NOT_COLLECTED -> ZygiskCopyKey.METHOD_SUMMARY_NOT_COLLECTED
        ZygiskSimdStackState.UNSUPPORTED -> ZygiskCopyKey.METHOD_SUMMARY_UNSUPPORTED
        ZygiskSimdStackState.UNAVAILABLE -> ZygiskCopyKey.METHOD_SUMMARY_UNAVAILABLE
        ZygiskSimdStackState.ANCHOR_UNAVAILABLE -> ZygiskCopyKey.METHOD_SUMMARY_ANCHOR_UNAVAILABLE
        ZygiskSimdStackState.LOCATOR_NOT_OBSERVED -> ZygiskCopyKey.METHOD_SUMMARY_LOCATOR_NOT_OBSERVED
        ZygiskSimdStackState.COLLECTED -> ZygiskCopyKey.METHOD_SUMMARY_COLLECTED
    },
)

internal fun missingHintReason(context: ProviderContext): UiText = text(
    when (context) {
        ProviderContext.NOT_REQUESTED -> ZygiskCopyKey.HINT_NOT_REQUESTED
        ProviderContext.INCOMPLETE -> ZygiskCopyKey.HINT_INCOMPLETE
        ProviderContext.CONFLICT -> ZygiskCopyKey.HINT_CONFLICT
        ProviderContext.MULTIPLE -> ZygiskCopyKey.HINT_MULTIPLE
        ProviderContext.NONE -> ZygiskCopyKey.HINT_NONE
        else -> ZygiskCopyKey.HINT_INCONSISTENT
    },
)

internal fun ruleValueText(value: ProviderRuleState?): UiText = text(
    when (value) {
        null -> ZygiskCopyKey.VALUE_UNKNOWN
        ProviderRuleState.ALLOWED -> ZygiskCopyKey.PROVIDER_RULE_ALLOWED
        ProviderRuleState.DENIED -> ZygiskCopyKey.PROVIDER_RULE_DENIED
        ProviderRuleState.INVALID_CONTEXT -> ZygiskCopyKey.PROVIDER_RULE_INVALID_CONTEXT
        ProviderRuleState.CONFLICT -> ZygiskCopyKey.PROVIDER_RULE_CONFLICT
        ProviderRuleState.UNAVAILABLE -> ZygiskCopyKey.PROVIDER_RULE_UNAVAILABLE
    },
)

internal fun flagText(value: Boolean): UiText = text(
    if (value) ZygiskCopyKey.VALUE_YES else ZygiskCopyKey.VALUE_NO,
)

internal fun policyFailureText(failure: ProviderPolicyFailure): UiText = text(
    when (failure) {
        ProviderPolicyFailure.COLLECTION_FAILED -> ZygiskCopyKey.PROVIDER_FAILURE_COLLECTION_FAILED
        ProviderPolicyFailure.UNVERIFIED_APP_ZYGOTE -> ZygiskCopyKey.PROVIDER_FAILURE_UNVERIFIED_APP_ZYGOTE
        ProviderPolicyFailure.ENFORCEMENT_NOT_VERIFIED -> ZygiskCopyKey.PROVIDER_FAILURE_ENFORCEMENT_NOT_VERIFIED
        ProviderPolicyFailure.POLICY_CONTROLS_FAILED -> ZygiskCopyKey.PROVIDER_FAILURE_POLICY_CONTROLS_FAILED
        ProviderPolicyFailure.RAW_CHECKS_INCOMPLETE -> ZygiskCopyKey.PROVIDER_FAILURE_RAW_CHECKS_INCOMPLETE
        ProviderPolicyFailure.INCONSISTENT_GENERATION -> ZygiskCopyKey.PROVIDER_FAILURE_INCONSISTENT_GENERATION
    },
)

/**
 * Localizes only the fixed explanations DuckDetector emits itself. Probe evidence, errno
 * text, exception messages and unrecognized native codes stay verbatim as
 * [ZygiskFdTrapDetailKind.RAW].
 */
internal fun fdTrapDetailText(
    kind: ZygiskFdTrapDetailKind,
    parameter: String,
    rawDetail: String,
): UiText = when (kind) {
    ZygiskFdTrapDetailKind.RAW -> literal(rawDetail)
    ZygiskFdTrapDetailKind.NOT_RUN -> text(ZygiskCopyKey.FD_TRAP_DETAIL_NOT_RUN)
    ZygiskFdTrapDetailKind.SETUP_FAILED -> text(ZygiskCopyKey.FD_TRAP_DETAIL_SETUP_FAILED, raw(parameter))
    ZygiskFdTrapDetailKind.SETUP_WRITE_FAILED -> text(ZygiskCopyKey.FD_TRAP_DETAIL_SETUP_WRITE_FAILED)
    ZygiskFdTrapDetailKind.SETUP_PREPARED -> text(ZygiskCopyKey.FD_TRAP_DETAIL_SETUP_PREPARED)
    ZygiskFdTrapDetailKind.VERIFY_EBADF -> text(ZygiskCopyKey.FD_TRAP_DETAIL_VERIFY_EBADF)
    ZygiskFdTrapDetailKind.VERIFY_FSTAT_FAILED ->
        text(ZygiskCopyKey.FD_TRAP_DETAIL_VERIFY_FSTAT_FAILED, raw(parameter))
    ZygiskFdTrapDetailKind.VERIFY_DRIFT -> text(ZygiskCopyKey.FD_TRAP_DETAIL_VERIFY_DRIFT)
    ZygiskFdTrapDetailKind.VERIFY_UNSTABLE_TARGET -> text(ZygiskCopyKey.FD_TRAP_DETAIL_VERIFY_UNSTABLE_TARGET)
    ZygiskFdTrapDetailKind.VERIFY_SURVIVED -> text(ZygiskCopyKey.FD_TRAP_DETAIL_VERIFY_SURVIVED, raw(parameter))
    ZygiskFdTrapDetailKind.SERVICE_NULL_DESCRIPTOR -> text(ZygiskCopyKey.FD_TRAP_DETAIL_SERVICE_NULL_DESCRIPTOR)
    ZygiskFdTrapDetailKind.SERVICE_VERIFICATION_FAILED ->
        text(ZygiskCopyKey.FD_TRAP_DETAIL_SERVICE_VERIFICATION_FAILED)
    ZygiskFdTrapDetailKind.NATIVE_BRIDGE_UNAVAILABLE ->
        text(ZygiskCopyKey.FD_TRAP_DETAIL_NATIVE_BRIDGE_UNAVAILABLE)
    ZygiskFdTrapDetailKind.SERVICE_TIMEOUT -> text(ZygiskCopyKey.FD_TRAP_DETAIL_SERVICE_TIMEOUT)
    ZygiskFdTrapDetailKind.SERVICE_STOPPED_BEFORE_CONNECT ->
        text(ZygiskCopyKey.FD_TRAP_DETAIL_SERVICE_STOPPED_BEFORE_CONNECT)
    ZygiskFdTrapDetailKind.SERVICE_NULL_BINDER -> text(ZygiskCopyKey.FD_TRAP_DETAIL_SERVICE_NULL_BINDER)
    ZygiskFdTrapDetailKind.SERVICE_NATIVE_UNAVAILABLE ->
        text(ZygiskCopyKey.FD_TRAP_DETAIL_SERVICE_NATIVE_UNAVAILABLE)
    ZygiskFdTrapDetailKind.BINDER_CALL_FAILED -> text(ZygiskCopyKey.FD_TRAP_DETAIL_BINDER_CALL_FAILED)
    ZygiskFdTrapDetailKind.SERVICE_BINDING_DIED -> text(ZygiskCopyKey.FD_TRAP_DETAIL_SERVICE_BINDING_DIED)
    ZygiskFdTrapDetailKind.SERVICE_BIND_FAILED -> text(ZygiskCopyKey.FD_TRAP_DETAIL_SERVICE_BIND_FAILED)
    ZygiskFdTrapDetailKind.SKIPPED_DEBUGGER -> text(ZygiskCopyKey.FD_TRAP_DETAIL_SKIPPED_DEBUGGER)
    ZygiskFdTrapDetailKind.NATIVE_HELPER_UNAVAILABLE ->
        text(ZygiskCopyKey.FD_TRAP_DETAIL_NATIVE_HELPER_UNAVAILABLE)
    ZygiskFdTrapDetailKind.DETAILS_UNAVAILABLE ->
        text(ZygiskCopyKey.FD_TRAP_DETAIL_DETAILS_UNAVAILABLE)
}

internal fun joinTwo(first: UiText, second: UiText): UiText =
    text(ZygiskCopyKey.LIST_JOIN_TWO, nested(first), nested(second))

internal fun joinThree(first: UiText, second: UiText, third: UiText): UiText =
    text(ZygiskCopyKey.LIST_JOIN_THREE, nested(first), nested(second), nested(third))
