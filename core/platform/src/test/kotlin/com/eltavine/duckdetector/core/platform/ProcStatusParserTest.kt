/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package com.eltavine.duckdetector.core.platform

import org.junit.Assert.assertEquals
import org.junit.Test

class ProcStatusParserTest {
    @Test
    fun missingOrMalformedTracerPidIsNotCleanZero() {
        for (input in listOf(
            emptyList(),
            listOf("Seccomp:\t2"),
            listOf("TracerPid:\tabc"),
            listOf("TracerPid:\t-1"),
            listOf("TracerPid:\t0", "TracerPid:\t0"),
        )) {
            assertEquals(-1, ProcStatusParser.parse(input).tracerPid)
        }
        assertEquals(-1, ProcStatusParser.parse(null).tracerPid)
    }

    @Test
    fun validValuesAndAbsentSeccompStayDistinct() {
        val observed = ProcStatusParser.parse(listOf("TracerPid:\t4321", "Seccomp:\t2"))
        assertEquals(4321, observed.tracerPid)
        assertEquals(2, observed.seccompMode)
        assertEquals(0, ProcStatusParser.parse(listOf("TracerPid:\t0")).tracerPid)
        assertEquals(-1, ProcStatusParser.parse(listOf("TracerPid:\t0")).seccompMode)
        assertEquals(-1, ProcStatusParser.parse(listOf("TracerPid:\t0", "Seccomp:\t9")).seccompMode)
    }
}
