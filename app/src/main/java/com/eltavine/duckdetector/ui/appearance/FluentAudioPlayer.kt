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

package com.eltavine.duckdetector.ui.appearance

import android.content.Context
import android.media.AudioAttributes
import android.media.MediaPlayer

/**
 * Plays a random audio file from `assets/fluent_mp3/` when switching to Fluent UI,
 * releasing the player when switching away, re-triggering, or exiting.
 */
internal class FluentAudioPlayer(context: Context) {
    private val appContext = context.applicationContext
    private var mediaPlayer: MediaPlayer? = null

    fun playRandom() {
        stopAndRelease()
        val audioFiles = runCatching { appContext.assets.list(ASSET_DIR) }
            .getOrNull()
            .orEmpty()
            .filter { fileName ->
                SUPPORTED_EXTENSIONS.any { ext -> fileName.endsWith(ext, ignoreCase = true) }
            }
        if (audioFiles.isEmpty()) return

        val chosen = audioFiles.random()
        val player = MediaPlayer()
        mediaPlayer = player
        try {
            player.setAudioAttributes(
                AudioAttributes.Builder()
                    .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .build(),
            )
            appContext.assets.openFd("$ASSET_DIR/$chosen").use { afd ->
                player.setDataSource(afd.fileDescriptor, afd.startOffset, afd.length)
            }
            player.setOnPreparedListener { prepared ->
                if (mediaPlayer === prepared) {
                    try {
                        prepared.start()
                    } catch (_: Exception) {
                        stopAndRelease()
                    }
                } else {
                    releaseQuietly(prepared)
                }
            }
            player.setOnCompletionListener { completed ->
                if (mediaPlayer === completed) {
                    stopAndRelease()
                }
            }
            player.setOnErrorListener { errored, _, _ ->
                if (mediaPlayer === errored) {
                    stopAndRelease()
                } else {
                    releaseQuietly(errored)
                }
                true
            }
            player.prepareAsync()
        } catch (_: Exception) {
            stopAndRelease()
        }
    }

    fun stopAndRelease() {
        val player = mediaPlayer ?: return
        mediaPlayer = null
        try {
            if (player.isPlaying) {
                player.stop()
            }
        } catch (_: Exception) {
        }
        try {
            player.reset()
        } catch (_: Exception) {
        }
        releaseQuietly(player)
    }

    private fun releaseQuietly(player: MediaPlayer) {
        try {
            player.release()
        } catch (_: Exception) {
        }
    }

    private companion object {
        const val ASSET_DIR = "fluent_mp3"
        val SUPPORTED_EXTENSIONS = listOf(".mp3", ".aac", ".m4a", ".ogg", ".wav")
    }
}
