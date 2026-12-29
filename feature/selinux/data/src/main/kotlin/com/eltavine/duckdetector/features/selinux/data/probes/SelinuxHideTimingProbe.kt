/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */
package com.eltavine.duckdetector.features.selinux.data.probes

import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.data.text.argRaw
import com.eltavine.duckdetector.features.selinux.data.text.uiMsg
import com.eltavine.duckdetector.features.selinux.data.text.uiRaw
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey as K
import com.eltavine.duckdetector.features.selinux.data.native.SelinuxHideTimingNativeBridge
import com.eltavine.duckdetector.features.selinux.data.native.SelinuxHideTimingSnapshot
import com.eltavine.duckdetector.features.selinux.data.native.SelinuxHideTimingState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle

internal fun buildSelinuxHideTimingMethod(result: SelinuxHideTimingSnapshot): SelinuxCheckResult {
    val state = result.state
    val details = if (state == SelinuxHideTimingState.UNAVAILABLE) {
        result.reason ?: "The ordinary-app probe could not run"
    } else buildString {
        append("/proc/thread-self/attr/current | native ordinary-app thread | ")
        append("A=self valid context; B=same length with leading newline; both write()=-EACCES.\n")
        append("Pairs=${result.pairs}; A median=${result.aMedianNs} ns; B median=${result.bMedianNs} ns; ")
        append("paired A-B p10/median/p90=${result.deltaP10Ns}/${result.deltaMedianNs}/${result.deltaP90Ns} ns; ")
        append("half medians=${result.firstHalfNs}/${result.secondHalfNs} ns; ")
        append("A slower=${result.aSlower}/${result.pairs}; context bytes=${result.contextLength}.\n")
        append("KernelSU df03912f processes A through its backup parser before SETCURRENT; ")
        append("its parent denies ordinary-app SETCURRENT before parsing either payload. ")
        append("Timing alone is device-dependent, not proof of KernelSU; no asymmetry cannot rule out hidden policy.")
    }
    val typedDetail: List<SelinuxText> = if (state == SelinuxHideTimingState.UNAVAILABLE) {
        listOf(result.reason?.let(::uiRaw) ?: uiMsg(K.DETAIL_HIDE_TIMING_UNAVAILABLE))
    } else buildList {
        add(uiMsg(K.DETAIL_HIDE_TIMING_HEADER, argRaw("/proc/thread-self/attr/current")))
        add(uiMsg(K.DETAIL_HIDE_TIMING_METHOD))
        add(
            uiMsg(
                K.DETAIL_HIDE_TIMING_PAIRS,
                argRaw(result.pairs.toString()),
                argRaw(result.aMedianNs.toString()),
                argRaw(result.bMedianNs.toString()),
            ),
        )
        add(
            uiMsg(
                K.DETAIL_HIDE_TIMING_PAIRED,
                argRaw(result.deltaP10Ns.toString()),
                argRaw(result.deltaMedianNs.toString()),
                argRaw(result.deltaP90Ns.toString()),
            ),
        )
        add(uiMsg(K.DETAIL_HIDE_TIMING_HALVES, argRaw(result.firstHalfNs.toString()), argRaw(result.secondHalfNs.toString())))
        add(
            uiMsg(
                K.DETAIL_HIDE_TIMING_SLOWER,
                argRaw(result.aSlower.toString()),
                argRaw(result.pairs.toString()),
                argRaw(result.contextLength.toString()),
            ),
        )
        add(uiMsg(K.DETAIL_HIDE_TIMING_INTERPRETATION))
    }
    return SelinuxCheckResult(
        method = SelinuxOracle.ATTR_CURRENT_TIMING.label,
        status = when (state) {
            SelinuxHideTimingState.CANDIDATE -> "Strong timing asymmetry (experimental)"
            SelinuxHideTimingState.NO_SIGNAL -> "No reproducible asymmetry"
            SelinuxHideTimingState.UNAVAILABLE -> "Unavailable"
        },
        statusCopy = uiMsg(
            when (state) {
                SelinuxHideTimingState.CANDIDATE -> K.STATUS_TIMING_STRONG_ASYMMETRY
                SelinuxHideTimingState.NO_SIGNAL -> K.STATUS_TIMING_NO_REPRODUCIBLE_ASYMMETRY
                SelinuxHideTimingState.UNAVAILABLE -> K.STATUS_UNAVAILABLE
            },
        ),
        isSecure = if (state == SelinuxHideTimingState.CANDIDATE) false else null,
        permissionDenied = false,
        details = details,
        detailCopy = typedDetail,
        oracle = SelinuxOracle.ATTR_CURRENT_TIMING,
    )
}
