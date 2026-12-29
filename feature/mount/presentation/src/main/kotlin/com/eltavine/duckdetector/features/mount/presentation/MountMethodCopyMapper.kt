package com.eltavine.duckdetector.features.mount.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.mount.domain.MountMethodDetailKind
import com.eltavine.duckdetector.features.mount.domain.MountMethodKind
import com.eltavine.duckdetector.features.mount.domain.MountMethodResult
import com.eltavine.duckdetector.features.mount.presentation.copy.MountCopyKey

/** Localizes fixed method explanations; RAW details remain producer evidence. */
internal class MountMethodCopyMapper(
    private val findingCopy: MountFindingCopyMapper = MountFindingCopyMapper(),
) {
    fun detail(result: MountMethodResult): UiText? {
        if (result.detailKind == MountMethodDetailKind.RAW) {
            return result.copyDetail?.let(MountCopyPartRenderer::render)
                ?: result.detail?.let(UiText::Literal)
        }
        if (result.detail.isNullOrBlank()) return null
        val args = result.copyArgs
        val fixed = when (result.detailKind) {
            MountMethodDetailKind.ANONYMOUS_FALLBACK -> msg(MountCopyKey.METHOD_DETAIL_ANONYMOUS_FALLBACK)
            MountMethodDetailKind.ZYGOTE_READY -> if (args.size >= 8) {
                val assessment = findingCopy.namespaceAssessment(result.namespaceAssessment, result.namespaceReasons)
                msg(
                    MountCopyKey.METHOD_DETAIL_ZYGOTE_READY,
                    TextArg.Nested(assessment),
                    *args.take(8).map(::lit).toTypedArray(),
                )
            } else {
                null
            }
            else -> fixedDetail(result, args)
        }
        return fixed ?: result.detail?.let(UiText::Literal)
    }

    private fun fixedDetail(result: MountMethodResult, args: List<String>): UiText? = when (result.kind) {
        MountMethodKind.STARTUP_PRELOAD -> msg(MountCopyKey.METHOD_DETAIL_STARTUP)
        MountMethodKind.ZYGOTE_NEXT -> msg(MountCopyKey.METHOD_DETAIL_ZYGOTE_PENDING)
        MountMethodKind.PATH_PROBES -> msg(MountCopyKey.METHOD_DETAIL_PATH)
        MountMethodKind.SHELL_TMP -> args.firstOrNull()?.let { msg(MountCopyKey.METHOD_DETAIL_SHELL_TMP, lit(it)) }
        MountMethodKind.PROC_MOUNTS -> msg(MountCopyKey.METHOD_DETAIL_MOUNTS)
        MountMethodKind.PROC_MAPS -> msg(MountCopyKey.METHOD_DETAIL_MAPS)
        MountMethodKind.PROC_MOUNTINFO -> msg(MountCopyKey.METHOD_DETAIL_MOUNTINFO)
        MountMethodKind.FILESYSTEM_PROBES -> msg(MountCopyKey.METHOD_DETAIL_FILESYSTEM)
        MountMethodKind.STATX_CROSS_CHECK -> msg(MountCopyKey.METHOD_DETAIL_STATX)
        else -> null
    }

    private fun msg(key: MountCopyKey, vararg args: TextArg): UiText = UiText.Message(key, args.toList())
    private fun lit(value: String): TextArg = TextArg.Literal(value)
}
