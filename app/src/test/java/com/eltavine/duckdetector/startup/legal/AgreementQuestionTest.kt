package com.eltavine.duckdetector.startup.legal

import kotlin.random.Random
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AgreementQuestionTest {
    @Test
    fun additionAllowsASumOf99WithoutAnEmptyOperandRange() {
        val question = generateAgreementQuestion(UpperBoundRandom(addition = true))
        assertEquals(AgreementQuestion("98 + 1 =", 99), question)
    }

    @Test
    fun subtractionAllows99AsTheFirstOperandAndZeroAsTheAnswer() {
        val question = generateAgreementQuestion(UpperBoundRandom(addition = false))
        assertEquals(AgreementQuestion("99 - 99 =", 0), question)
    }

    @Test
    fun generatedAnswersMatchTheDisplayedQuestionAndFitInTwoDigits() {
        val random = Random(42)
        repeat(2_000) {
            val (prompt, answer) = generateAgreementQuestion(random)
            val (first, operator, second, equals) = prompt.split(' ')
            assertEquals("=", equals)
            assertTrue(first.toInt() in 10..99)
            assertTrue(second.toInt() in 1..first.toInt())
            assertTrue(answer in 0..99)
            val expected = when (operator) {
                "+" -> first.toInt() + second.toInt()
                "-" -> first.toInt() - second.toInt()
                else -> error("Unexpected operator in $prompt")
            }
            assertEquals(prompt, expected, answer)
        }
    }

    private class UpperBoundRandom(private val addition: Boolean) : Random() {
        override fun nextBoolean() = addition
        override fun nextBits(bitCount: Int): Int = error("Unexpected random draw")
        override fun nextInt(from: Int, until: Int): Int {
            require(from < until)
            return until - 1
        }
    }
}
