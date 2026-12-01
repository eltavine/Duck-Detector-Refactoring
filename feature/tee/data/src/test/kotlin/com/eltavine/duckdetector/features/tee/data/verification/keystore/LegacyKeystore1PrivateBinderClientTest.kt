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
package com.eltavine.duckdetector.features.tee.data.verification.keystore

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LegacyKeystore1PrivateBinderClientTest {
    class OldAidl {
        fun get(name: String): ByteArray? = name.toByteArray()
    }
    class NewAidl {
        fun get(name: String, uid: Int): ByteArray? = (name + uid).toByteArray()
    }
    class Unrelated {
        fun get(name: String, uid: String): ByteArray? = (name + uid).toByteArray()
        fun get(name: String, uid: Long): String = name + uid
    }

    private val client = LegacyKeystore1PrivateBinderClient()

    @Test fun oldAidlGetNameIsSupported() {
        val method = client.selectGetMethod(OldAidl::class.java)
        assertNotNull(method)
        assertEquals(1, method!!.parameterCount)
    }

    @Test fun modernAidlGetNameAndUidIsSupported() {
        val method = client.selectGetMethod(NewAidl::class.java)
        assertNotNull(method)
        assertEquals(2, method!!.parameterCount)
        assertEquals(Int::class.javaPrimitiveType, method.parameterTypes.last())
    }

    @Test fun unrelatedGetSignaturesDoNotBecomeCertificateSources() {
        assertNull(client.selectGetMethod(Unrelated::class.java))
    }

    @Test fun missingOrFailedReadDoesNotBecomeValidComparisonCoverage() {
        assertFalse(LegacyKeystore1PrivateBinderClient.RawReply().coverageComplete)
        assertFalse(LegacyKeystore1PrivateBinderClient.RawReply(
            attempted = true, userRead = true, caRead = false,
        ).coverageComplete)
        assertTrue(LegacyKeystore1PrivateBinderClient.RawReply(
            attempted = true, userRead = true, caRead = true,
            user = null, ca = null,
        ).coverageComplete)
    }
}
