// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.dangerousapps.data.probes

import android.content.Context
import com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageInventoryAnomalyPolicy
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsCatalog
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusComparisonLimit
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusDebugPackages
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusQueryScope
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusSettingState
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.coroutineContext

class OplusDebugPackageProbe internal constructor(private val platform: OplusDebugPackagePlatform) {
    constructor(context: Context) : this(AndroidOplusDebugPackagePlatform(context.applicationContext))

    suspend fun run(
        visibility: DangerousPackageVisibility,
        suspiciouslyLow: Boolean,
        applications: Set<String>,
    ): OplusDebugPackages {
        coroutineContext.ensureActive()
        val raw = try {
            if (!platform.isCandidate()) return OplusDebugPackages(OplusSettingState.UNSUPPORTED)
            platform.setting()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: SecurityException) {
            return OplusDebugPackages(OplusSettingState.PERMISSION_DENIED)
        } catch (_: Exception) {
            return OplusDebugPackages(OplusSettingState.UNAVAILABLE)
        }
        coroutineContext.ensureActive()
        if (raw == null) return OplusDebugPackages(OplusSettingState.EMPTY)
        if (raw.length > MAX_CHARS) return OplusDebugPackages(OplusSettingState.TOO_LARGE)
        if (raw.isBlank()) return OplusDebugPackages(OplusSettingState.EMPTY)

        val limits = linkedSetOf<OplusComparisonLimit>()
        val names = linkedSetOf<String>()
        for (entry in raw.splitToSequence(',')) {
            val name = entry.trim()
            if (name.isEmpty()) continue
            if (name.length <= MAX_PACKAGE_CHARS && PACKAGE_NAME.matches(name)) {
                names += name
            } else {
                limits += OplusComparisonLimit.MALFORMED_ENTRY
            }
        }
        if (names.isEmpty()) return OplusDebugPackages(OplusSettingState.INVALID)
        val matches = names.filter { it in DangerousAppsCatalog.targetByPackage }
        val result = OplusDebugPackages(OplusSettingState.AVAILABLE, matches)
        val inventory = if (visibility == DangerousPackageVisibility.FULL && limits.isEmpty()) {
            if (suspiciouslyLow || platform.caller !in applications) {
                limits += OplusComparisonLimit.INVENTORY_INVALID
                null
            } else {
                installedPackages(limits)
            }
        } else null

        // Unrelated names never enter a point query unless both inventory baselines succeeded.
        val scope = if (inventory == null) OplusQueryScope.DECLARED else OplusQueryScope.FULL
        val candidates = if (inventory == null) {
            names.filter { it in DECLARED_PACKAGES }
        } else {
            names.sortedBy { it !in DangerousAppsCatalog.targetByPackage }
        }
        val scoped = result.copy(scope = scope)
        val compared = compare(scoped, candidates, inventory, applications, limits)
        if (compared.missingCount > 0 && attempt(limits) { platform.singleVisibleProfile() } != true) {
            limits += OplusComparisonLimit.PROFILE_AMBIGUOUS
        }
        // Settings and PM have no shared snapshot. Discard every positive observation if the
        // record changed or access was lost during the comparison, including catalog-only hits.
        if (matches.isNotEmpty() || compared.missingCount > 0) {
            val stable = attempt(limits) { platform.setting() == raw }
            if (stable != true) {
                if (stable == false) limits += OplusComparisonLimit.SETTING_CHANGED
                return OplusDebugPackages(OplusSettingState.UNSTABLE, limits = limits)
            }
        }
        return compared.copy(limits = limits)
    }

    private suspend fun installedPackages(limits: MutableSet<OplusComparisonLimit>): Set<String>? {
        val packages = attempt(limits) { platform.installedPackages() } ?: return null
        if (platform.caller !in packages ||
            packages.size < InstalledPackageInventoryAnomalyPolicy.SUSPICIOUSLY_LOW_VISIBLE_PACKAGE_COUNT
        ) {
            limits += OplusComparisonLimit.INVENTORY_INVALID
            return null
        }
        return packages
    }

    private suspend fun compare(
        result: OplusDebugPackages,
        candidates: List<String>,
        inventory: Set<String>?,
        applications: Set<String>,
        limits: MutableSet<OplusComparisonLimit>,
    ): OplusDebugPackages {
        if (candidates.isEmpty() || !callerVisible(limits)) return result
        if (candidates.size > MAX_QUERIES) limits += OplusComparisonLimit.QUERY_LIMIT
        val missing = mutableListOf<String>()
        var compared = 0
        for (name in candidates.take(MAX_QUERIES)) {
            // A denial or service failure ends the batch to avoid repeating failed IPC calls.
            val visible = attempt(limits) { platform.visible(name) } ?: break
            // A positive reply from any PM view vetoes an absence inference, including on races.
            val pointDisagrees = inventory != null && visible != (name in inventory)
            if (pointDisagrees || (!visible && name in applications)) {
                limits += OplusComparisonLimit.PM_DISAGREEMENT
                continue
            }
            compared++
            if (!visible) missing += name
        }
        if (missing.isNotEmpty() && !callerVisible(limits)) return result
        return result.copy(
            comparedCount = compared,
            missingCount = missing.size,
            missingTargets = missing.filter { it in DangerousAppsCatalog.targetByPackage },
        )
    }

    private suspend fun callerVisible(limits: MutableSet<OplusComparisonLimit>): Boolean {
        val visible = attempt(limits) { platform.visible(platform.caller) }
        if (visible == false) limits += OplusComparisonLimit.CALLER_MISSING
        return visible == true
    }

    private suspend inline fun <T> attempt(limits: MutableSet<OplusComparisonLimit>, call: () -> T): T? {
        coroutineContext.ensureActive()
        val value = try {
            call()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: SecurityException) {
            limits += OplusComparisonLimit.PERMISSION_DENIED
            null
        } catch (_: Exception) {
            limits += OplusComparisonLimit.QUERY_FAILED
            null
        }
        coroutineContext.ensureActive()
        return value
    }

    internal companion object {
        const val MAX_CHARS = 65_536
        const val MAX_QUERIES = 512
        // AOSP FrameworkParsingPackageUtils.MAX_FILE_NAME_SIZE, with nonempty ASCII segments.
        private const val MAX_PACKAGE_CHARS = 223
        private val PACKAGE_NAME = Regex("""[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+""")
        val DECLARED_PACKAGES = setOf(
            "org.frknkrc44.hma_oss", "com.tsng.hidemyapplist", "bin.mt.plus.canary", "bin.mt.termex",
        )
    }
}
