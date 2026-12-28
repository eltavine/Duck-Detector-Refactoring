package com.eltavine.duckdetector.features.su.presentation

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.su.domain.SuDaemonFinding
import com.eltavine.duckdetector.features.su.domain.SuFailureKind
import com.eltavine.duckdetector.features.su.domain.SuMethodDetail
import com.eltavine.duckdetector.features.su.domain.SuMethodKind
import com.eltavine.duckdetector.features.su.domain.SuMethodOutcome
import com.eltavine.duckdetector.features.su.domain.SuMethodResult
import com.eltavine.duckdetector.features.su.domain.SuMethodSummaryKind
import com.eltavine.duckdetector.features.su.domain.SuReport
import com.eltavine.duckdetector.features.su.domain.SuStage
import com.eltavine.duckdetector.features.su.presentation.model.SuCardCopy
import com.eltavine.duckdetector.features.su.presentation.model.SuHeaderFact
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey

internal fun suDaemon(name: String, path: String = "/data/adb/$name"): SuDaemonFinding =
    SuDaemonFinding(name = name, path = path)

internal fun suMethod(
    kind: SuMethodKind = SuMethodKind.UNKNOWN,
    summaryKind: SuMethodSummaryKind = SuMethodSummaryKind.UNKNOWN,
    outcome: SuMethodOutcome = SuMethodOutcome.CLEAN,
    label: String = "customLabel",
    summary: String = "customSummary",
    detail: String? = null,
    detailFacts: SuMethodDetail = SuMethodDetail.None,
): SuMethodResult = SuMethodResult(
    label = label,
    summary = summary,
    outcome = outcome,
    detail = detail,
    kind = kind,
    summaryKind = summaryKind,
    detailFacts = detailFacts,
)

internal fun suReport(
    stage: SuStage = SuStage.READY,
    suBinaries: List<String> = emptyList(),
    daemons: List<SuDaemonFinding> = emptyList(),
    selfContext: String = "u:r:untrusted_app:s0:c10,c256",
    selfContextAbnormal: Boolean = false,
    suspiciousProcesses: List<String> = emptyList(),
    nativeAvailable: Boolean = true,
    checkedSuPathCount: Int = 12,
    checkedDaemonPathCount: Int = 7,
    unobservablePathCount: Int = 0,
    checkedProcessCount: Int = 18,
    deniedProcessCount: Int = 2,
    methods: List<SuMethodResult> = emptyList(),
    errorMessage: String? = null,
    failureKind: SuFailureKind = SuFailureKind.MESSAGE,
): SuReport = SuReport(
    stage = stage,
    suBinaries = suBinaries,
    daemons = daemons,
    selfContext = selfContext,
    selfContextAbnormal = selfContextAbnormal,
    suspiciousProcesses = suspiciousProcesses,
    nativeAvailable = nativeAvailable,
    checkedSuPathCount = checkedSuPathCount,
    checkedDaemonPathCount = checkedDaemonPathCount,
    unobservablePathCount = unobservablePathCount,
    checkedProcessCount = checkedProcessCount,
    deniedProcessCount = deniedProcessCount,
    methods = methods,
    errorMessage = errorMessage,
    failureKind = failureKind,
)

internal fun suCopy(
    stage: SuStage = SuStage.READY,
    suBinaries: List<String> = emptyList(),
    daemons: List<SuDaemonFinding> = emptyList(),
    selfContext: String = "u:r:untrusted_app:s0:c10,c256",
    selfContextAbnormal: Boolean = false,
    suspiciousProcesses: List<String> = emptyList(),
    nativeAvailable: Boolean = true,
    checkedSuPathCount: Int = 12,
    checkedDaemonPathCount: Int = 7,
    unobservablePathCount: Int = 0,
    checkedProcessCount: Int = 18,
    deniedProcessCount: Int = 2,
    methods: List<SuMethodResult> = emptyList(),
    errorMessage: String? = null,
    failureKind: SuFailureKind = SuFailureKind.MESSAGE,
): SuCardCopy = SuCardCopyMapper().map(
    suReport(
        stage = stage,
        suBinaries = suBinaries,
        daemons = daemons,
        selfContext = selfContext,
        selfContextAbnormal = selfContextAbnormal,
        suspiciousProcesses = suspiciousProcesses,
        nativeAvailable = nativeAvailable,
        checkedSuPathCount = checkedSuPathCount,
        checkedDaemonPathCount = checkedDaemonPathCount,
        unobservablePathCount = unobservablePathCount,
        checkedProcessCount = checkedProcessCount,
        deniedProcessCount = deniedProcessCount,
        methods = methods,
        errorMessage = errorMessage,
        failureKind = failureKind,
    ),
)

internal fun copyKeyOf(text: UiText): SuCopyKey = when (text) {
    is UiText.Message -> text.key as SuCopyKey
    is UiText.Plural -> text.key as SuCopyKey
    is UiText.Literal -> error("Expected a keyed text but was literal: ${text.value}")
}

internal fun collectKeys(text: UiText, into: MutableSet<CopyKey>) {
    when (text) {
        is UiText.Literal -> Unit
        is UiText.Message -> {
            into += text.key
            text.args.forEach { arg -> if (arg is TextArg.Nested) collectKeys(arg.text, into) }
        }
        is UiText.Plural -> {
            into += text.key
            text.args.forEach { arg -> if (arg is TextArg.Nested) collectKeys(arg.text, into) }
        }
    }
}

internal fun collectKeySet(vararg texts: UiText): Set<CopyKey> = buildSet {
    texts.forEach { collectKeys(it, this) }
}

internal fun SuCardCopy.allTexts(): List<UiText> = buildList {
    add(title)
    add(subtitle)
    add(verdict)
    add(summary)
    headerFacts.forEach { fact ->
        add(fact.label)
        add(fact.value)
    }
    artifactRows.forEach { row -> add(row.label); add(row.value); row.detail?.let(::add) }
    contextRows.forEach { row -> add(row.label); add(row.value); row.detail?.let(::add) }
    impactItems.forEach { add(it.text) }
    methodRows.forEach { row -> add(row.label); add(row.value); row.detail?.let(::add) }
    scanRows.forEach { row -> add(row.label); add(row.value); row.detail?.let(::add) }
}

internal fun SuCardCopy.allKeys(): Set<CopyKey> = buildSet {
    allTexts().forEach { collectKeys(it, this) }
}

internal fun SuCardCopy.fact(fact: SuHeaderFact) = headerFacts.single { it.fact == fact }
