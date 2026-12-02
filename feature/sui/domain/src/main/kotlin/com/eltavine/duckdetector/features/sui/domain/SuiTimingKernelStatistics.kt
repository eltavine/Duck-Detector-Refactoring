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

import kotlin.math.abs
import kotlin.math.asinh
import kotlin.math.exp
import kotlin.math.ln

/**
 * U-style empirical kernel distances over paired Binder samples. Time-series
 * dependence invalidates the usual independent-sample unbiasedness guarantees.
 * Research-only, not an authenticated Sui detection or stock-system FPR proof.
 */
object SuiTimingKernelStatistics {
    const val BLOCK_COUNT = 12
    const val PAIRS_PER_COMPARISON_PER_BLOCK = 80
    private val bandwidths = doubleArrayOf(0.5, 1.0, 2.0)

    /** comparison: 0=SUI/A, 1=SUI/B, 2=A/B; timing in actual call order. */
    data class PairSample(val comparison: Int, val reversed: Boolean,
                          val firstNs: Long, val secondNs: Long)

    data class Calibration(val device: String, val fingerprint: String,
                           val center: List<Double>, val scale: List<Double>,
                           val marginalCutoff: Double, val calibrationCount: Int) {
        init {
            require(center.size == 6 && center.all(Double::isFinite))
            require(scale.size == 6 && scale.all { it.isFinite() && it > 0.0 })
            require(marginalCutoff.isFinite() && calibrationCount > 0)
        }
    }
    data class Analysis(val blockEstimates: List<List<Double>>, val features: List<Double>,
                        val normalizationFloorCount: Int, val marginalScore: Double?,
                        val jointScore: Double?, val marginalCutoff: Double?,
                        val candidateExceeded: Boolean)
    private data class Point(val x: Double, val y: Double = 0.0)
    private data class RawPair(val cmp: Int, val firstCode: Int, val secondCode: Int,
                               val first: Double, val second: Double)

    fun calibrationFor(device: String, fingerprint: String): Calibration? =
        SuiTimingResearchCalibration.match(device, fingerprint)

    private fun median(a: DoubleArray): Double {
        require(a.isNotEmpty() && a.all(Double::isFinite))
        val sorted = a.copyOf().apply { sort() }
        val i = sorted.size / 2
        return if (sorted.size % 2 == 0) (sorted[i-1] + sorted[i])/2.0 else sorted[i]
    }
    private fun mad(a: DoubleArray): Double {
        val med = median(a)
        return median(DoubleArray(a.size) { abs(a[it] - med) })
    }

    /** Three Gaussian bandwidths, excluding the within-sample diagonal. */
    private fun kernelMeans(a: List<Point>, b: List<Point>, within: Boolean): DoubleArray {
        require(a.isNotEmpty() && b.isNotEmpty())
        if (within) require(a === b && a.size > 1)
        val sums = DoubleArray(3)
        for (i in a.indices) for (j in b.indices) {
            if (within && i == j) continue
            val dx = a[i].x - b[j].x
            val dy = a[i].y - b[j].y
            val sq = dx*dx + dy*dy
            for (h in bandwidths.indices) {
                val bandwidth = bandwidths[h]
                sums[h] += exp(-sq/(2*bandwidth*bandwidth))
            }
        }
        val size = if (within) a.size.toDouble()*(a.size-1) else a.size.toDouble()*b.size
        for (h in sums.indices) sums[h] /= size
        return sums
    }
    private fun lse3(z: List<Double>, start: Int): Double {
        val m = maxOf(z[start], z[start+1], z[start+2])
        return m + ln((exp(z[start]-m)+exp(z[start+1]-m)+exp(z[start+2]-m))/3.0)
    }

    fun analyze(blocks: List<List<PairSample>>, calibration: Calibration?): Analysis {
        require(blocks.size == BLOCK_COUNT)
        var floors = 0
        val kernelBlocks = blocks.map { block ->
            require(block.size == 3 * PAIRS_PER_COMPARISON_PER_BLOCK)
            require((0..2).all { comparison ->
                block.count { it.comparison == comparison } == PAIRS_PER_COMPARISON_PER_BLOCK
            })
            val controls = Array(2) { ArrayList<Double>() }
            val raw = block.map { sample ->
                require(sample.comparison in 0..2 && sample.firstNs > 0 && sample.secondNs > 0)
                val a = if (sample.comparison == 2) 1 else 0
                val b = if (sample.comparison == 0) 1 else 2
                val firstCode = if (sample.reversed) b else a
                val secondCode = if (sample.reversed) a else b
                val x = ln(1.0 + sample.firstNs)
                val y = ln(1.0 + sample.secondNs)
                if (firstCode != 0) controls[0].add(x)
                if (secondCode != 0) controls[1].add(y)
                RawPair(sample.comparison, firstCode, secondCode, x, y)
            }
            val centers = DoubleArray(2)
            val scales = DoubleArray(2)
            for (order in 0..1) {
                val arr = controls[order].toDoubleArray()
                centers[order] = median(arr)
                val scale = 1.4826 * mad(arr)
                if (scale < 0.001) floors++
                scales[order] = maxOf(0.001, scale)
            }
            val perCode = Array(3) { ArrayList<Point>(160) }
            val perPair = Array(3) { ArrayList<Point>(80) }
            for (row in raw) {
                val z0 = (row.first - centers[0])/scales[0]
                val z1 = (row.second - centers[1])/scales[1]
                perCode[row.firstCode].add(Point(z0))
                perCode[row.secondCode].add(Point(z1))
                val canonicalA = if (row.cmp == 2) 1 else 0
                val za = if (row.firstCode == canonicalA) z0 else z1
                val zb = if (row.firstCode == canonicalA) z1 else z0
                perPair[row.cmp].add(Point(abs(za-zb), (za+zb)/2.0))
            }
            val t = perCode[0]; val a = perCode[1]; val b = perCode[2]
            val tt = kernelMeans(t,t,true)
            val aa = kernelMeans(a,a,true)
            val bb = kernelMeans(b,b,true)
            val ta = kernelMeans(t,a,false)
            val tb = kernelMeans(t,b,false)
            val ab = kernelMeans(a,b,false)
            val controlsPaired = perPair[2]
            val cc = kernelMeans(controlsPaired,controlsPaired,true)
            val result = DoubleArray(9)
            for (h in 0..2) {
                // Same finite-sample U-style mixture estimator as the frozen Python probe.
                result[h] = tt[h] + 0.25*(aa[h]+bb[h]+2*ab[h])-ta[h]-tb[h]
                result[3+h] = aa[h]+bb[h]-2*ab[h]
            }
            for (comparison in 0..1) {
                val target = perPair[comparison]
                val xx = kernelMeans(target,target,true)
                val xc = kernelMeans(target,controlsPaired,false)
                for (h in 0..2) result[6+h] += (xx[h]+cc[h]-2*xc[h])/2.0
            }
            result.toList()
        }
        val cols = intArrayOf(0,1,2,6,7,8)
        val features = cols.map { column ->
            asinh(1000.0*median(DoubleArray(BLOCK_COUNT) { kernelBlocks[it][column] }))
        }
        if (calibration == null)
            return Analysis(kernelBlocks,features,floors,null,null,null,false)
        val z = features.mapIndexed { i,x -> (x-calibration.center[i])/calibration.scale[i] }
        val marginal = lse3(z,0)
        val joint = lse3(z,3)
        return Analysis(kernelBlocks,features,floors,marginal,joint,calibration.marginalCutoff,
            marginal > calibration.marginalCutoff)
    }
}
