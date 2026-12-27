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

package com.eltavine.duckdetector.core.ui.copy

import android.content.Context
import android.content.res.Resources
import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.CopyResolver
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import java.text.NumberFormat

/**
 * Renders [UiText] descriptors with the Android resources bound in [catalog].
 *
 * Strings are resolved when [resolve] is called, using the locale of the [Context]'s current
 * resources. Android selects the translation (falling back to the default `values` resources) and
 * the plural category; [AndroidCopyResolver] only resolves nested descriptors, formats counts and
 * passes positional arguments in order. A missing binding or an entry of the wrong kind is a
 * programming error and throws [IllegalStateException] instead of displaying a raw key.
 */
public class AndroidCopyResolver internal constructor(
    private val access: CopyResourceAccess,
    private val catalog: AndroidCopyCatalog,
) : CopyResolver {
    public constructor(context: Context, catalog: AndroidCopyCatalog) : this(
        access = AndroidCopyResourceAccess(
            resources = context.resources,
        ),
        catalog = catalog,
    )

    override fun resolve(text: UiText): String = when (text) {
        is UiText.Literal -> text.value
        is UiText.Message -> {
            val resourceId = when (val entry = entryFor(text.key)) {
                is CopyEntry.Text -> entry.resourceId
                is CopyEntry.Plural -> throw IllegalStateException(
                    "Copy key ${text.key} is bound to a plural entry but used as a message",
                )
            }
            access.text(resourceId, resolveArgs(text.args))
        }
        is UiText.Plural -> {
            val resourceId = when (val entry = entryFor(text.key)) {
                is CopyEntry.Plural -> entry.resourceId
                is CopyEntry.Text -> throw IllegalStateException(
                    "Copy key ${text.key} is bound to a text entry but used as a plural",
                )
            }
            access.plural(
                resourceId = resourceId,
                quantity = text.count
                    .coerceIn(Int.MIN_VALUE.toLong(), Int.MAX_VALUE.toLong())
                    .toInt(),
                args = resolveArgs(text.args),
            )
        }
    }

    private fun resolveArgs(args: List<TextArg>): Array<Any> = Array<Any>(args.size) { index ->
        when (val arg = args[index]) {
            is TextArg.Literal -> arg.value
            is TextArg.Count -> access.formatCount(arg.value)
            is TextArg.Nested -> resolve(arg.text)
        }
    }

    private fun entryFor(key: CopyKey): CopyEntry =
        catalog[key] ?: throw IllegalStateException(
            "No copy entry is bound for key $key",
        )
}

/** The resource and number-formatting operations [AndroidCopyResolver] needs from Android. */
internal interface CopyResourceAccess {
    fun text(@StringRes resourceId: Int, args: Array<Any>): String

    fun plural(@PluralsRes resourceId: Int, quantity: Int, args: Array<Any>): String

    fun formatCount(value: Long): String
}

private class AndroidCopyResourceAccess(
    private val resources: Resources,
) : CopyResourceAccess {
    override fun text(resourceId: Int, args: Array<Any>): String =
        if (args.isEmpty()) {
            resources.getString(resourceId)
        } else {
            resources.getString(resourceId, *args)
        }

    override fun plural(resourceId: Int, quantity: Int, args: Array<Any>): String =
        if (args.isEmpty()) {
            resources.getQuantityString(resourceId, quantity)
        } else {
            resources.getQuantityString(resourceId, quantity, *args)
        }

    override fun formatCount(value: Long): String =
        NumberFormat.getIntegerInstance(resources.configuration.locales[0]).format(value)
}
