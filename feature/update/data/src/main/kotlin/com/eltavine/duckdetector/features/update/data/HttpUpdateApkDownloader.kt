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

package com.eltavine.duckdetector.features.update.data

import com.eltavine.duckdetector.features.update.domain.MAX_UPDATE_APK_BYTES
import com.eltavine.duckdetector.features.update.domain.NightlyUpdateApk
import com.eltavine.duckdetector.features.update.domain.UpdateApkDownloader
import com.eltavine.duckdetector.features.update.domain.UpdateDownloadFailure
import com.eltavine.duckdetector.features.update.domain.UpdateDownloadProgress
import com.eltavine.duckdetector.features.update.domain.UpdateDownloadResult
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import kotlin.coroutines.coroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/**
 * APK transport may use acceleration, but its digest and size must match an independent HTTPS
 * fetch of the official manifest. Failure to obtain that baseline never falls back to proxy trust.
 */
internal class HttpUpdateApkDownloader(
    private val downloadDirectory: File,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val trustedApk: suspend (NightlyUpdateApk) -> NightlyUpdateApk = { apk ->
        NightlyManifestSource(HttpUrlConnectionUpdateClient()).forApk(apk)
    },
    private val openConnection: (URL) -> HttpURLConnection = {
        it.openConnection() as HttpURLConnection
    },
    private val nanoTime: () -> Long = System::nanoTime,
    private val openOutput: (File) -> OutputStream = File::outputStream,
) : UpdateApkDownloader {

    override suspend fun download(
        apk: NightlyUpdateApk,
        downloadUrl: String,
        onProgress: (UpdateDownloadProgress) -> Unit,
    ): UpdateDownloadResult = withContext(ioDispatcher) {
        var partial: File? = null
        try {
            if (apk.sizeBytes !in 1..MAX_UPDATE_APK_BYTES || !SHA256_PATTERN.matches(apk.sha256)) {
                return@withContext UpdateDownloadResult.Failed(UpdateDownloadFailure.MANIFEST_UNAVAILABLE)
            }
            coroutineContext.ensureActive()
            val trusted = try {
                trustedApk(apk)
            } catch (cancellation: CancellationException) {
                throw cancellation
            } catch (_: Exception) {
                return@withContext UpdateDownloadResult.Failed(UpdateDownloadFailure.MANIFEST_UNAVAILABLE)
            }
            if (trusted != apk) {
                return@withContext UpdateDownloadResult.Failed(UpdateDownloadFailure.MANIFEST_UNAVAILABLE)
            }
            coroutineContext.ensureActive()
            val pending = withIoFailure(UpdateDownloadFailure.STORAGE) {
                if (!downloadDirectory.isDirectory && !downloadDirectory.mkdirs()) {
                    return@withContext UpdateDownloadResult.Failed(UpdateDownloadFailure.STORAGE)
                }
                File.createTempFile("update-", ".part", downloadDirectory)
            }
            partial = pending
            withIoFailure(UpdateDownloadFailure.NETWORK) {
                streamToFile(downloadUrl, pending, apk) { progress ->
                    withIoFailure(UpdateDownloadFailure.UNKNOWN) { onProgress(progress) }
                }
            }
            coroutineContext.ensureActive()
            // Content addressing prevents different releases with the same asset name colliding.
            val target = File(downloadDirectory, "${apk.sha256.lowercase()}.apk")
            val renamed = withIoFailure(UpdateDownloadFailure.STORAGE) { pending.renameTo(target) }
            if (!renamed) {
                return@withContext UpdateDownloadResult.Failed(UpdateDownloadFailure.STORAGE)
            }
            partial = null
            onProgress(UpdateDownloadProgress(apk.sizeBytes, apk.sizeBytes))
            UpdateDownloadResult.Ready(target.absolutePath)
        } catch (cancellation: CancellationException) {
            throw cancellation
        } catch (failure: UpdateDownloadFailureException) {
            UpdateDownloadResult.Failed(failure.reason)
        } catch (_: Exception) {
            UpdateDownloadResult.Failed(UpdateDownloadFailure.UNKNOWN)
        } finally {
            try {
                partial?.delete()
            } catch (_: SecurityException) {
                // Cleanup is best effort and must not replace cancellation or the original failure.
            }
        }
    }

    private suspend fun streamToFile(
        url: String,
        file: File,
        apk: NightlyUpdateApk,
        onProgress: (UpdateDownloadProgress) -> Unit,
    ) {
        val context = coroutineContext
        val connection = openUpdateConnection(
            initialUrl = URL(url),
            accept = "application/octet-stream",
            connectTimeoutMillis = CONNECT_TIMEOUT_MILLIS,
            readTimeoutMillis = READ_TIMEOUT_MILLIS,
            openConnection = openConnection,
            checkActive = { context.ensureActive() },
        )
        try {
            if (connection.responseCode != HttpURLConnection.HTTP_OK) {
                throw UpdateDownloadFailureException(UpdateDownloadFailure.NETWORK)
            }
            val length = connection.contentLengthLong
            if (length >= 0L && length != apk.sizeBytes) {
                throw UpdateDownloadFailureException(UpdateDownloadFailure.SIZE_MISMATCH)
            }
            val digest = MessageDigest.getInstance("SHA-256")
            onProgress(UpdateDownloadProgress(0L, apk.sizeBytes))
            val bytesRead = connection.inputStream.use { input ->
                withIoFailure(UpdateDownloadFailure.STORAGE) {
                    openOutput(file).use { output ->
                        copyApk(input, output, apk.sizeBytes, digest, onProgress)
                    }
                }
            }
            if (bytesRead != apk.sizeBytes) {
                throw UpdateDownloadFailureException(UpdateDownloadFailure.SIZE_MISMATCH)
            }
            val actualHash = digest.digest().joinToString("") { "%02x".format(it) }
            if (!actualHash.equals(apk.sha256, ignoreCase = true)) {
                throw UpdateDownloadFailureException(UpdateDownloadFailure.DIGEST_MISMATCH)
            }
        } finally {
            connection.disconnect()
        }
    }

    private suspend fun copyApk(
        input: InputStream,
        output: OutputStream,
        expectedSize: Long,
        digest: MessageDigest,
        onProgress: (UpdateDownloadProgress) -> Unit,
    ): Long {
        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
        var bytesRead = 0L
        var lastProgressTime = nanoTime()
        while (true) {
            coroutineContext.ensureActive()
            val count = withIoFailure(UpdateDownloadFailure.NETWORK) { input.read(buffer) }
            if (count < 0) return bytesRead
            // Check before writing, even for chunked bodies and dishonest headers.
            if (count.toLong() > expectedSize - bytesRead) {
                throw UpdateDownloadFailureException(UpdateDownloadFailure.SIZE_MISMATCH)
            }
            output.write(buffer, 0, count)
            digest.update(buffer, 0, count)
            bytesRead += count
            val now = nanoTime()
            if (bytesRead < expectedSize && now - lastProgressTime >= PROGRESS_INTERVAL_NANOS) {
                onProgress(UpdateDownloadProgress(bytesRead, expectedSize))
                lastProgressTime = now
            }
        }
    }

    // A read can fail inside the output stream's use block. Keep the innermost I/O reason,
    // including when closing the other stream also fails.
    private inline fun <T> withIoFailure(reason: UpdateDownloadFailure, block: () -> T): T = try {
        block()
    } catch (failure: IOException) {
        throw UpdateDownloadFailureException(reason, failure)
    } catch (failure: SecurityException) {
        throw UpdateDownloadFailureException(reason, failure)
    }

    private class UpdateDownloadFailureException(
        val reason: UpdateDownloadFailure,
        cause: Exception? = null,
    ) : Exception(reason.name, cause)

    private companion object {
        private val SHA256_PATTERN = Regex("[0-9a-fA-F]{64}")
        private const val CONNECT_TIMEOUT_MILLIS = 10_000
        private const val READ_TIMEOUT_MILLIS = 30_000
        private const val PROGRESS_INTERVAL_NANOS = 250_000_000L
    }
}
