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

package com.eltavine.duckdetector.capability.systemproperties.domain

/**
 * Stable identity of the typed semantics attached to a [SystemPropertySignal].
 *
 * [LITERAL] is intentionally part of the enum: canonical text of such a signal is opaque and must
 * be shown verbatim. Every other entry names one human-readable template family emitted by the
 * systemproperties capability producers and is carried by the matching
 * [SystemPropertySignalSemantics] variant.
 */
public enum class SystemPropertySignalKind {
    LITERAL,
    RAW_BOOT_PARAMETER_MISMATCH,
    VERIFIED_BOOT_COHERENCE,
    BUILD_PROFILE_COHERENCE,
    PARTITION_VERIFICATION_COHERENCE,
    SOURCE_MISMATCH,
    FRAMEWORK_CONSTANT_DRIFT,
    BUILD_TYPE_FINGERPRINT_TAIL,
    BUILD_TAGS_FINGERPRINT_TAIL,
    PROPERTY_BUILD_TYPE_FINGERPRINT_TAIL,
    PROPERTY_BUILD_TAGS_FINGERPRINT_TAIL,
}

/**
 * Typed meaning of the canonical, human-visible [SystemPropertySignal] fields.
 *
 * The canonical `property`, `description`, `value` and `detail` strings stay populated with their
 * original English wording for compatibility and export. Consumers choose localized copy from the
 * typed variant (or [kind]) instead of parsing or matching that wording.
 *
 * Every string and list inside a variant is raw evidence: property names, property or framework
 * values, partition names and technical identifiers. Consumers render them as literal arguments;
 * none of them is a resource key or a translation. Source enum entries are likewise rendered by
 * the consuming feature's own copy, not by this shared module.
 */
public sealed interface SystemPropertySignalSemantics {
    public val kind: SystemPropertySignalKind

    /**
     * Canonical text is raw, external/dynamic diagnostic output or comes from a producer that has
     * not assigned typed semantics. Display it verbatim; do not translate, parse or split it.
     */
    public data object Literal : SystemPropertySignalSemantics {
        override val kind: SystemPropertySignalKind = SystemPropertySignalKind.LITERAL
    }

    /**
     * The value of a system property differs from the raw value supplied by a boot parameter.
     *
     * @property propertyName raw `ro.boot.*` property name.
     * @property propertyValue value of the property as read through [propertySource].
     * @property propertySource source that supplied [propertyValue].
     * @property bootValue raw value supplied by [bootSource].
     * @property bootSource boot parameter source ([SystemPropertySource.BOOTCONFIG] or
     * [SystemPropertySource.CMDLINE]); also carried by [SystemPropertySignal.source].
     */
    public data class RawBootParameterMismatch(
        val propertyName: String,
        val propertyValue: String,
        val propertySource: SystemPropertySource,
        val bootValue: String,
        val bootSource: SystemPropertySource,
    ) : SystemPropertySignalSemantics {
        override val kind: SystemPropertySignalKind =
            SystemPropertySignalKind.RAW_BOOT_PARAMETER_MISMATCH
    }

    /**
     * Verified boot state contradicts the reported lock state.
     *
     * @property verifiedBootState raw `ro.boot.verifiedbootstate` value.
     * @property flashLocked raw `ro.boot.flash.locked` value.
     * @property vbmetaDeviceState raw `ro.boot.vbmeta.device_state` value.
     */
    public data class VerifiedBootCoherence(
        val verifiedBootState: String,
        val flashLocked: String,
        val vbmetaDeviceState: String,
    ) : SystemPropertySignalSemantics {
        override val kind: SystemPropertySignalKind =
            SystemPropertySignalKind.VERIFIED_BOOT_COHERENCE
    }

    /**
     * A user build reports the debuggable flag.
     *
     * @property buildType effective build type: `ro.build.type`, or the framework Build type when
     * the property is absent or blank.
     * @property debuggable raw `ro.debuggable` value.
     */
    public data class BuildProfileCoherence(
        val buildType: String,
        val debuggable: String,
    ) : SystemPropertySignalSemantics {
        override val kind: SystemPropertySignalKind =
            SystemPropertySignalKind.BUILD_PROFILE_COHERENCE
    }

    /**
     * A green/yellow verified boot state contradicts dm-verity partition flags.
     *
     * @property verifiedBootState raw `ro.boot.verifiedbootstate` value.
     * @property disabledPartitions raw partition property names whose value is `0`, in canonical
     * property order. A non-empty list is also the typed condition behind the `Disabled` value.
     * @property loggingPartitions raw partition property names whose value is `2`, in canonical
     * property order.
     */
    public data class PartitionVerificationCoherence(
        val verifiedBootState: String,
        val disabledPartitions: List<String>,
        val loggingPartitions: List<String>,
    ) : SystemPropertySignalSemantics {
        override val kind: SystemPropertySignalKind =
            SystemPropertySignalKind.PARTITION_VERIFICATION_COHERENCE
    }

    /**
     * Multiple read sources disagree on the value of one property.
     *
     * @property propertyName raw property name; [SystemPropertySignal.source] remains the
     * preferred source of the read.
     * @property observations sanitized non-blank source values in canonical display order.
     */
    public data class SourceMismatch(
        val propertyName: String,
        val observations: List<SourceObservation>,
    ) : SystemPropertySignalSemantics {
        override val kind: SystemPropertySignalKind =
            SystemPropertySignalKind.SOURCE_MISMATCH

        /**
         * One source's sanitized value as shown in the canonical detail, paired with its source.
         */
        public data class SourceObservation(
            val source: SystemPropertySource,
            val value: String,
        )
    }

    /**
     * A framework Build constant differs from the corresponding system property.
     *
     * @property propertyName raw property name (`ro.build.type`, `ro.build.tags` or
     * `ro.build.fingerprint`).
     * @property propertyValue property value read from the device.
     * @property frameworkName literal framework identifier (`Build.TYPE`, `Build.TAGS` or
     * `Build.FINGERPRINT`); a technical name, not translatable wording.
     * @property frameworkValue framework constant value.
     */
    public data class FrameworkConstantDrift(
        val propertyName: String,
        val propertyValue: String,
        val frameworkName: String,
        val frameworkValue: String,
    ) : SystemPropertySignalSemantics {
        override val kind: SystemPropertySignalKind =
            SystemPropertySignalKind.FRAMEWORK_CONSTANT_DRIFT
    }

    /**
     * `android.os.Build.TYPE` differs from the type component of the fingerprint format tail.
     *
     * @property buildType raw framework `Build.TYPE` value.
     * @property fingerprintType raw type parsed from the fingerprint tail.
     */
    public data class BuildTypeFingerprintTail(
        val buildType: String,
        val fingerprintType: String,
    ) : SystemPropertySignalSemantics {
        override val kind: SystemPropertySignalKind =
            SystemPropertySignalKind.BUILD_TYPE_FINGERPRINT_TAIL
    }

    /**
     * `android.os.Build.TAGS` differs from the tags component of the fingerprint format tail.
     *
     * @property buildTags raw framework `Build.TAGS` value.
     * @property fingerprintTags raw tags parsed from the fingerprint tail.
     */
    public data class BuildTagsFingerprintTail(
        val buildTags: String,
        val fingerprintTags: String,
    ) : SystemPropertySignalSemantics {
        override val kind: SystemPropertySignalKind =
            SystemPropertySignalKind.BUILD_TAGS_FINGERPRINT_TAIL
    }

    /**
     * `ro.build.type` differs from the type component of the fingerprint format tail.
     *
     * @property propertyValue raw `ro.build.type` value read from the device.
     * @property fingerprintType raw type parsed from the fingerprint tail.
     */
    public data class PropertyBuildTypeFingerprintTail(
        val propertyValue: String,
        val fingerprintType: String,
    ) : SystemPropertySignalSemantics {
        override val kind: SystemPropertySignalKind =
            SystemPropertySignalKind.PROPERTY_BUILD_TYPE_FINGERPRINT_TAIL
    }

    /**
     * `ro.build.tags` differs from the tags component of the fingerprint format tail.
     *
     * @property propertyValue raw `ro.build.tags` value read from the device.
     * @property fingerprintTags raw tags parsed from the fingerprint tail.
     */
    public data class PropertyBuildTagsFingerprintTail(
        val propertyValue: String,
        val fingerprintTags: String,
    ) : SystemPropertySignalSemantics {
        override val kind: SystemPropertySignalKind =
            SystemPropertySignalKind.PROPERTY_BUILD_TAGS_FINGERPRINT_TAIL
    }
}
