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

package com.eltavine.duckdetector

import android.app.Activity
import android.app.NativeActivity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.RemoteException
import android.view.ViewGroup
import android.webkit.WebView
import android.widget.FrameLayout
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.ComposeView
import androidx.core.content.IntentCompat
import com.eltavine.duckdetector.core.designsystem.theme.DuckDetectorTheme
import com.eltavine.duckdetector.core.designsystem.theme.DuckMiuixStyle
import com.eltavine.duckdetector.core.designsystem.theme.FluentCoolMicaState
import com.eltavine.duckdetector.core.designsystem.theme.LocalFluentCoolMicaState
import com.eltavine.duckdetector.core.ui.AppBuildInfo
import com.eltavine.duckdetector.core.ui.LocalAppBuildInfo
import com.eltavine.duckdetector.core.ui.copy.AndroidCopyResolver
import com.eltavine.duckdetector.core.ui.copy.LocalCopyResolver
import com.eltavine.duckdetector.features.settings.presentation.model.AppLanguage
import com.eltavine.duckdetector.sdk.DuckDetector
import com.eltavine.duckdetector.integrity.FailStopPreference
import com.eltavine.duckdetector.ui.DetectorFeatures
import com.eltavine.duckdetector.ui.DuckDetectorApp
import com.eltavine.duckdetector.ui.StartupBootstrapLoadingScreen
import com.eltavine.duckdetector.ui.appearance.UiAppearance
import com.eltavine.duckdetector.ui.appearance.UiAppearanceStore
import com.eltavine.duckdetector.ui.language.AppLanguageRuntime
import com.eltavine.duckdetector.ui.shell.AppDestination
import io.github.xiaotong6666.uihelper.chrome.ProvideFluentCoolNavigationMica
import io.github.xiaotong6666.uihelper.mode.LocalMiuixVisualStyle
import io.github.xiaotong6666.uihelper.mode.MiuixVisualStyle
import io.github.xiaotong6666.uihelper.mode.UiMode
import kotlinx.coroutines.launch
import kotlin.system.exitProcess

// Debug-only visual comparison without changing saved appearance preferences.
private const val EXTRA_FLUENT_COOL_NAVIGATION = "com.eltavine.duckdetector.extra.FLUENT_COOL_NAVIGATION"

class MainActivity : ComponentActivity() {

    private var procMountSampler: WebView? = null
    private val coolFluentNavigation = mutableStateOf(false)

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLanguageRuntime.wrap(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        FailStopPreference.getInstance(applicationContext)
        updateFluentNavigationPreview(intent)
        DuckDetector.captureLaunchEvidence(intent)
        enableEdgeToEdge()
        // Attached before Compose starts, as the SDK asks.
        procMountSampler = DuckDetector.createProcMountSampler(this)
        val root = FrameLayout(this)
        procMountSampler?.let { sampler ->
            root.addView(sampler, FrameLayout.LayoutParams(1, 1))
        }
        val composeView = ComposeView(this)
        root.addView(
            composeView,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )
        setContentView(root)
        val appearanceStore = UiAppearanceStore.getInstance(applicationContext)
        composeView.setContent {
            // The selected tab belongs to the app, even when a skin replaces its themed subtree.
            var destination by rememberSaveable { mutableStateOf(AppDestination.MAIN) }
            // Resolve the saved style before rendering to avoid flashing the default on cold start.
            val appearance by produceState<UiAppearance?>(initialValue = null, key1 = appearanceStore) {
                appearanceStore.appearance.collect { value = it }
            }
            val scope = rememberCoroutineScope()
            var appLanguage by remember {
                mutableStateOf(AppLanguageRuntime.current(this@MainActivity))
            }
            val resolvedAppearance = appearance
            val visualStyle = if (
                resolvedAppearance?.mode == UiMode.Miuix && resolvedAppearance.miuixStyle == DuckMiuixStyle.Os4
            ) MiuixVisualStyle.Os4 else MiuixVisualStyle.Os3
            CompositionLocalProvider(
                LocalAppBuildInfo provides appBuildInfo,
                LocalMiuixVisualStyle provides visualStyle,
                LocalFluentCoolMicaState provides FluentCoolMicaState(
                    enabled = resolvedAppearance?.fluentCoolMica == true,
                    onEnabledChange = { enabled ->
                        scope.launch { appearanceStore.setFluentCoolMica(enabled) }
                    },
                ),
                LocalCopyResolver provides remember {
                    AndroidCopyResolver(this@MainActivity, DetectorFeatures.copyCatalog)
                },
            ) {
                if (resolvedAppearance == null) {
                    StartupBootstrapLoadingScreen()
                } else {
                    DuckDetectorTheme(uiMode = resolvedAppearance.mode) {
                        ProvideFluentCoolNavigationMica(enabled = coolFluentNavigation.value) {
                            DuckDetectorApp(
                                destination = destination,
                                onSelectDestination = { destination = it },
                                miuixStyle = resolvedAppearance.miuixStyle,
                                onMiuixStyleChange = { selected ->
                                    scope.launch { appearanceStore.setMiuixStyle(selected) }
                                },
                                onUiModeChange = { selected ->
                                    scope.launch { appearanceStore.setMode(selected) }
                                },
                                appLanguage = appLanguage,
                                onAppLanguageChange = { selected ->
                                    if (selected != appLanguage) {
                                        appLanguage = selected
                                        AppLanguageRuntime.select(this@MainActivity, selected)
                                    }
                                },
                            )
                        }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        updateFluentNavigationPreview(intent)
        DuckDetector.captureLaunchEvidence(intent)
    }

    private fun updateFluentNavigationPreview(intent: Intent) {
        coolFluentNavigation.value =
            BuildConfig.DEBUG && intent.getBooleanExtra(EXTRA_FLUENT_COOL_NAVIGATION, false)
    }

    override fun onDestroy() {
        val sampler = procMountSampler
        (sampler?.parent as? ViewGroup)?.removeView(sampler)
        sampler?.destroy()
        procMountSampler = null
        super.onDestroy()
    }

    private val appBuildInfo = AppBuildInfo(
        versionName = BuildConfig.VERSION_NAME,
        versionCode = BuildConfig.VERSION_CODE,
        buildHash = BuildConfig.BUILD_HASH,
        buildTimeUtc = BuildConfig.BUILD_TIME_UTC,
        isAlphaVersion = BuildConfig.isAlphaVersion,
    )
}

private const val EXTRA_EXIT = "exit"

internal fun Context.restartForScan() {
    val exit = Messenger(Handler(mainLooper) { exitProcess(0) })
    startActivity(Intent(this, RescanActivity::class.java).putExtra(EXTRA_EXIT, exit))
}

internal class RescanActivity : Activity(), IBinder.DeathRecipient {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val exit = IntentCompat.getParcelableExtra(intent, EXTRA_EXIT, Messenger::class.java) ?: return finish()
        try {
            exit.binder.linkToDeath(this, 0)
            exit.send(Message.obtain())
        } catch (_: RemoteException) {
            binderDied()
        }
    }

    override fun binderDied() = runOnUiThread {
        if (isFinishing || isDestroyed) return@runOnUiThread
        startActivity(Intent.makeRestartActivityTask(ComponentName(this, NativeActivity::class.java)))
        finish()
    }
}
