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

package com.eltavine.duckdetector.sdk

import android.app.Activity
import android.app.AppComponentFactory
import android.app.Application
import android.app.Service
import android.content.BroadcastReceiver
import android.content.ContentProvider
import android.content.Intent
import android.content.pm.ApplicationInfo
import org.junit.Assert.assertSame
import org.junit.Test

class DuckDetectorAppComponentFactoryTest {

    @Test
    fun delegatesAllComponentInstantiationCallsToHostFactory() {
        val expectedClassLoader = javaClass.classLoader!!
        val expectedApplication = Application()
        val expectedActivity = Activity()
        val expectedReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: android.content.Context?, intent: Intent?) = Unit
        }
        val expectedService = object : Service() {
            override fun onBind(intent: Intent?) = null
        }
        val expectedProvider = object : ContentProvider() {
            override fun onCreate() = false
            override fun query(
                uri: android.net.Uri,
                projection: Array<out String>?,
                selection: String?,
                selectionArgs: Array<out String>?,
                sortOrder: String?,
            ) = null
            override fun getType(uri: android.net.Uri) = null
            override fun insert(uri: android.net.Uri, values: android.content.ContentValues?) = null
            override fun delete(uri: android.net.Uri, selection: String?, selectionArgs: Array<out String>?) = 0
            override fun update(
                uri: android.net.Uri,
                values: android.content.ContentValues?,
                selection: String?,
                selectionArgs: Array<out String>?,
            ) = 0
        }

        val hostFactory = object : AppComponentFactory() {
            override fun instantiateClassLoader(cl: ClassLoader, aInfo: ApplicationInfo) = expectedClassLoader
            override fun instantiateApplication(cl: ClassLoader, className: String) = expectedApplication
            override fun instantiateActivity(cl: ClassLoader, className: String, intent: Intent?) = expectedActivity
            override fun instantiateReceiver(cl: ClassLoader, className: String, intent: Intent?) = expectedReceiver
            override fun instantiateService(cl: ClassLoader, className: String, intent: Intent?) = expectedService
            override fun instantiateProvider(cl: ClassLoader, className: String) = expectedProvider
        }

        val factory = DuckDetectorAppComponentFactory(hostFactory)
        assertSame(expectedClassLoader, factory.instantiateClassLoader(expectedClassLoader, ApplicationInfo()))
        assertSame(expectedApplication, factory.instantiateApplication(expectedClassLoader, "com.example.App"))
        assertSame(expectedActivity, factory.instantiateActivity(expectedClassLoader, "com.example.Main", null))
        assertSame(expectedReceiver, factory.instantiateReceiver(expectedClassLoader, "com.example.Recv", null))
        assertSame(expectedService, factory.instantiateService(expectedClassLoader, "com.example.Svc", null))
        assertSame(expectedProvider, factory.instantiateProvider(expectedClassLoader, "com.example.Prov"))
    }
}
