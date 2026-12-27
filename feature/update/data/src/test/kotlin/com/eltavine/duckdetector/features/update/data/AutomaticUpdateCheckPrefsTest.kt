/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.update.data

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AutomaticUpdateCheckPrefsTest {
    @get:Rule val folder = TemporaryFolder()

    @Test
    fun `same observer recovers from a read error and follows later changes`() = runTest {
        val file = folder.newFile("updates.preferences_pb")
        file.writeBytes(byteArrayOf(10, -1))
        val data = PreferenceDataStoreFactory.create(scope = backgroundScope) { file }
        val store = AutomaticUpdateCheckStore(data)

        val states = store.prefs.onEach { prefs ->
            if (prefs.readFailed) {
                assertFalse(prefs.enabled)
                file.writeBytes(byteArrayOf())
                store.setEnabled(true)
            } else if (prefs.choice == true) {
                store.setEnabled(false)
            }
        }.take(3).toList()

        assertEquals(listOf(null, true, false), states.map { it.choice })
        assertFalse(AutomaticUpdateCheckStore(data).prefs.first().enabled)
    }

    @Test
    fun `default checks do not count as an explicit choice`() {
        val initial = AutomaticUpdateCheckPrefs(choice = null)
        assertTrue(initial.enabled)
        assertNull(initial.choice)
        assertTrue(AutomaticUpdateCheckPrefs(choice = true).enabled)
        assertFalse(AutomaticUpdateCheckPrefs(choice = false).enabled)
    }

    @Test
    fun `a read error disables network checks without reporting a manual choice`() {
        val failed = AutomaticUpdateCheckPrefs(choice = null, readFailed = true)
        assertFalse(failed.enabled)
        assertNull(failed.choice)
    }
}
