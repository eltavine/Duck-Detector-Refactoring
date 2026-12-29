/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.dashboard.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.CopyResolver
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyKey
import java.text.NumberFormat
import java.util.Locale
import org.junit.Assert.fail

internal fun dashboardTestResolver(localeDir: String): CopyResolver = DashboardTemplateCopyResolver(
    templates = DashboardCopyTestResources.stringTemplates(localeDir),
    locale = if (localeDir == DashboardCopyTestResources.SIMPLIFIED_CHINESE) {
        Locale.SIMPLIFIED_CHINESE
    } else {
        Locale.US
    },
)

internal class DashboardTemplateCopyResolver(
    private val templates: Map<String, String>,
    private val locale: Locale,
    private val externalTemplates: Map<CopyKey, String> = emptyMap(),
) : CopyResolver {
    override fun resolve(text: UiText): String = when (text) {
        is UiText.Literal -> text.value
        is UiText.Message -> format(argumentValues(text.args), template(text.key))
        is UiText.Plural -> format(argumentValues(text.args), template(text.key))
    }

    private fun template(key: CopyKey): String {
        if (key is DashboardCopyKey) {
            val name = "dashboard_copy_${key.name.lowercase()}"
            templates[name]?.let { return it }
        }
        return externalTemplates[key] ?: error("No template for $key in $locale")
    }

    private fun argumentValues(args: List<TextArg>): List<String> = args.map { argument ->
        when (argument) {
            is TextArg.Literal -> argument.value
            is TextArg.Count -> NumberFormat.getIntegerInstance(locale).format(argument.value)
            is TextArg.Nested -> resolve(argument.text)
        }
    }

    private fun format(arguments: List<String>, template: String): String {
        var rendered = template
        arguments.forEachIndexed { index, value ->
            rendered = rendered.replace("${'%'}${index + 1}${'$'}s", value)
        }
        if (PLACEHOLDER.containsMatchIn(rendered)) {
            fail("Unresolved placeholder in rendered dashboard copy: $rendered")
        }
        return rendered
    }

    private companion object {
        val PLACEHOLDER = Regex("%\\d+\\$[a-z]")
    }
}
