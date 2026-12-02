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

package com.eltavine.duckdetector.features.sui.domain

/**
 * Frozen experimental reference profiles. The original device identifiers and
 * full build fingerprints are not checked into the repository. Each SHA-256
 * key encodes both device and build fingerprint and is matched exactly at runtime.
 * The digest is an obfuscated match key, not a privacy or security boundary.
 *
 * Reference controls are not a validated absent-Sui population. Unmatched
 * builds have no threshold and therefore cannot yield a timing warning.
 */
internal object SuiTimingResearchCalibration {
    private val calibrations = listOf(
        SuiTimingKernelStatistics.Calibration(
            device = "reference-1",
            fingerprint = "a2cec17a27fe2b47063ff44b370d30f71de6e0feeb0e24156054e932197440c2",
            center = listOf(-1.4049040205320924, -1.321936746468516, -0.8665616473427122, -1.7010879297051447, -1.706346105822854, -1.4252372466936403),
            scale = listOf(0.5614255965627647, 0.47468905044772025, 0.3277770421187736, 0.781471637044254, 0.5989564009915248, 0.4372980189243416),
            marginalCutoff = 3.2112782896219425,
            calibrationCount = 52,
        ),
        SuiTimingKernelStatistics.Calibration(
            device = "reference-2",
            fingerprint = "a0b5180b467ff0f3aa602ba1bb8af2f2763464b952f1d03184cd08453bacbc93",
            center = listOf(-1.5609521577711978, -1.437975483594812, -1.0175780492689204, -1.9850082546426302, -2.029346356125897, -1.606079972430814),
            scale = listOf(0.3672517619178873, 0.32443678900362843, 0.2304136015294016, 0.4710180533434773, 0.4160498101114808, 0.39523968132714354),
            marginalCutoff = 9.303927742529458,
            calibrationCount = 52,
        ),
        SuiTimingKernelStatistics.Calibration(
            device = "reference-3",
            fingerprint = "0885d3d09a0308269e6b0fa1c9dc9987b2242589c3eb4065dc94da98dd0f21ec",
            center = listOf(-1.2993191477107944, -1.2128732628950631, -0.9374709826674483, -1.7095439047990753, -1.774519770166349, -1.5948412533802783),
            scale = listOf(0.6558940892457746, 0.5678757918835647, 0.300407860813133, 0.7202469558137646, 0.6625607516551721, 0.5132685418042167),
            marginalCutoff = 2.6519192099088267,
            calibrationCount = 52,
        ),
    )

    fun match(device: String, fingerprint: String): SuiTimingKernelStatistics.Calibration? {
        val bytes = (device + "\u0000" + fingerprint).toByteArray(Charsets.UTF_8)
        val key = java.security.MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return calibrations.singleOrNull { it.fingerprint == key }
    }
}
