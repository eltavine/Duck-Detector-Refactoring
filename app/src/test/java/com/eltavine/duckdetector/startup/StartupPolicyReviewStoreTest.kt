package com.eltavine.duckdetector.startup

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import java.io.IOException
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class StartupPolicyReviewStoreTest {
    @get:Rule val folder = TemporaryFolder()

    @Test
    fun `same observer sees completion after a failed read and a successful retry`() = runTest {
        val file = folder.newFile("review.preferences_pb")
        file.writeBytes(byteArrayOf(10, -1))
        val data = PreferenceDataStoreFactory.create(scope = backgroundScope) { file }
        val store = StartupPolicyReviewStore(data)

        val states = store.prefs.map { it.completed }.onEach { completed ->
            if (!completed) {
                val failure = runCatching { store.complete() }.exceptionOrNull()
                assertTrue(failure is IOException)
                assertFalse(store.prefs.first().completed)
                file.writeBytes(byteArrayOf())
                store.complete()
            }
        }.take(2).toList()

        assertEquals(listOf(false, true), states)
        assertTrue(StartupPolicyReviewStore(data).prefs.first().completed)
    }
}
