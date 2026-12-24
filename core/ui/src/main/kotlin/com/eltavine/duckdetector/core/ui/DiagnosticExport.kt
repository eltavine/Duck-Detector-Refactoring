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

package com.eltavine.duckdetector.core.ui

import android.content.ClipData
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Debug
import android.os.Environment
import android.provider.MediaStore
import android.widget.Toast
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.semantics
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.withResumed
import java.io.File
import java.io.OutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext

private const val HEAP_MIME = "application/octet-stream"
private val exporting = Mutex()

/** Share only the selected file, with a temporary read grant to the chosen recipient. */
public fun Context.shareExport(uri: Uri, mime: String) {
    val send = Intent(Intent.ACTION_SEND).apply {
        type = mime
        putExtra(Intent.EXTRA_STREAM, uri)
        clipData = ClipData.newRawUri(null, uri)
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    try {
        startActivity(Intent.createChooser(send, null))
    } catch (_: android.content.ActivityNotFoundException) {
        notifyExport(getString(R.string.export_share_failed))
    } catch (_: SecurityException) {
        notifyExport(getString(R.string.export_share_failed))
    }
}

private fun Context.notifyExport(message: String) {
    Toast.makeText(this, message, Toast.LENGTH_LONG).show()
}

/** Keep the job alive if a lazy row scrolls off screen. Never launch a chooser over another app. */
@Composable
public fun Modifier.heapExportOnDoubleTap(
    isolatedCapture: (suspend (Context, OutputStream) -> Unit)? = null,
): Modifier {
    val owner = LocalLifecycleOwner.current
    val context = LocalContext.current
    val resources = LocalResources.current
    val version = LocalAppBuildInfo.current.versionCode
    val actionLabel = stringResource(R.string.heap_export_action)
    val action = rememberUpdatedState<() -> Unit> {
        owner.lifecycleScope.launch {
            if (!exporting.tryLock()) {
                context.notifyExport(resources.getString(R.string.heap_export_busy))
                return@launch
            }
            try {
                context.notifyExport(resources.getString(R.string.heap_export_started))
                val saved = withContext(Dispatchers.IO) {
                    context.applicationContext.saveHeap(version, isolatedCapture)
                }
                owner.lifecycle.withResumed {
                    context.notifyExport(resources.getString(R.string.heap_export_saved, saved.name))
                    context.shareExport(saved.uri, HEAP_MIME)
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                context.notifyExport(resources.getString(R.string.heap_export_failed))
            } finally {
                exporting.unlock()
            }
        }
    }
    return semantics {
        customActions = listOf(CustomAccessibilityAction(actionLabel) { action.value(); true })
    }.pointerInput(Unit) {
        detectTapGestures(onDoubleTap = { action.value() })
    }
}

private data class SavedHeap(val uri: Uri, val name: String)

internal fun heapFileName(model: String, api: Int, version: Int, isolated: Boolean, date: Date): String {
    val device = model.trim().replace(Regex("[^a-zA-Z0-9._-]+"), "_").take(48).ifBlank { "unknown" }
    val timestamp = SimpleDateFormat("yyyyMMdd_HHmmss_SSS", Locale.ROOT).format(date)
    val process = if (isolated) "isolated" else "main"
    return "duck_detector_${process}_heap_${device}_api${api}_v${version}_$timestamp.hprof"
}

private suspend fun Context.saveHeap(
    version: Int,
    isolatedCapture: (suspend (Context, OutputStream) -> Unit)?,
): SavedHeap {
    val name = heapFileName(Build.MODEL, Build.VERSION.SDK_INT, version, isolatedCapture != null, Date())
    if (isolatedCapture != null) {
        return contentResolver.publishHeap(name) { output -> isolatedCapture(this, output) }
    }

    // The public ART API takes a filesystem path. Do not pass a content URI or a shared-storage path.
    val temp = File.createTempFile("duck-heap-", ".hprof", cacheDir)
    try {
        Debug.dumpHprofData(temp.absolutePath)
        currentCoroutineContext().ensureActive()
        check(temp.length() > 0)
        return contentResolver.publishHeap(name) { output ->
            temp.inputStream().use { input -> input.copyTo(output, 64 * 1024) }
        }
    } finally {
        temp.delete()
    }
}

private suspend fun ContentResolver.publishHeap(
    name: String,
    write: suspend (OutputStream) -> Unit,
): SavedHeap {
    val values = ContentValues().apply {
        put(MediaStore.MediaColumns.DISPLAY_NAME, name)
        put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/")
        put(MediaStore.MediaColumns.MIME_TYPE, HEAP_MIME)
        put(MediaStore.MediaColumns.IS_PENDING, 1)
    }
    // Insert a new item even if the name exists. MediaStore allocates a unique path.
    val uri = checkNotNull(insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values))
    var published = false
    try {
        checkNotNull(openOutputStream(uri)).use { write(it) }
        currentCoroutineContext().ensureActive()
        val actualName = query(uri, arrayOf(MediaStore.MediaColumns.DISPLAY_NAME), null, null, null)
            ?.use { if (it.moveToFirst()) it.getString(0) else null } ?: name
        values.clear()
        values.put(MediaStore.MediaColumns.IS_PENDING, 0)
        check(update(uri, values, null, null) == 1)
        published = true
        return SavedHeap(uri, actualName)
    } finally {
        if (!published) runCatching { delete(uri, null, null) }
    }
}
