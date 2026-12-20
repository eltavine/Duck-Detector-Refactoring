package com.eltavine.duckdetector.features.settings.ui.components

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ContributorDialogLifecycleTest {
    @Test
    fun fluentDismissAndReopenCannotShowOrClearTheWrongProfile() {
        val first = profile("first")
        val second = profile("second")

        assertEquals(first, contributorDialogProfile(true, first, null))
        assertNull(contributorLoginAfterDismiss(true, first.login, first.login))
        assertNull(contributorDialogProfile(true, null, first))
        assertEquals(second, contributorDialogProfile(true, second, first))
        assertEquals(second.login, contributorLoginAfterDismiss(true, second.login, first.login))
    }

    @Test
    fun animatedDialogsStillUseTheRetainedProfileWhileClosing() {
        val first = profile("first")
        assertEquals(first, contributorDialogProfile(false, null, first))
        assertNull(contributorLoginAfterDismiss(false, first.login, first.login))
    }

    private fun profile(login: String) = AuthorProfile(
        login = login,
        name = login,
        profileUrl = "https://example.invalid/$login",
        avatarAssetPath = null,
        contributionSummary = "",
        contributions = emptyList(),
    )
}
