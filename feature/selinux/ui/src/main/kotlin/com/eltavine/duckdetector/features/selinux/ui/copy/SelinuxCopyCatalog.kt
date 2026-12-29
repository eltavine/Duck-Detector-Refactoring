package com.eltavine.duckdetector.features.selinux.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog

/** Binds every SELinux card copy key to a resource owned by this feature. */
val SelinuxCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.merge(
    listOf(
        SelinuxCommonCopyCatalog,
        SelinuxHeadlineCopyCatalog,
        SelinuxRowsCopyCatalog,
        SelinuxImpactCopyCatalog,
        SelinuxAvcCopyCatalog,
        SelinuxSidtabCopyCatalog,
        SelinuxTimingCopyCatalog,
        SelinuxSectionCopyCatalog,
        SelinuxDiagnosticCopyCatalog,
    ),
)
