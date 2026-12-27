/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.startup.legal

import kotlin.random.Random

internal data class AgreementQuestion(val prompt: String, val answer: Int)

internal fun generateAgreementQuestion(random: Random = Random.Default): AgreementQuestion {
    return if (random.nextBoolean()) {
        // Leave room for a positive addend even when the sum reaches 99.
        val first = (10..98).random(random)
        val second = (1..minOf(first, 99 - first)).random(random)
        AgreementQuestion("$first + $second =", first + second)
    } else {
        val first = (10..99).random(random)
        val second = (1..first).random(random)
        AgreementQuestion("$first - $second =", first - second)
    }
}
