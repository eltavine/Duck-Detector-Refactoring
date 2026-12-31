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

package com.eltavine.duckdetector.sdk;

import android.app.Activity;
import android.app.AppComponentFactory;
import android.app.Application;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupEarlyIoCapture;

public class DuckDetectorAppComponentFactory extends AppComponentFactory {
    private final AppComponentFactory delegate;

    public DuckDetectorAppComponentFactory() {
        this(null);
    }

    public DuckDetectorAppComponentFactory(AppComponentFactory delegate) {
        super();
        this.delegate = delegate;
        captureAtAppComponentFactory();
    }

    public static void captureAtAppComponentFactory() {
        StartupEarlyIoCapture.captureAtAppComponentFactory();
    }

    @Override
    public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo aInfo) {
        return delegate != null
            ? delegate.instantiateClassLoader(cl, aInfo)
            : super.instantiateClassLoader(cl, aInfo);
    }

    @Override
    public Application instantiateApplication(ClassLoader cl, String className)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return delegate != null
            ? delegate.instantiateApplication(cl, className)
            : super.instantiateApplication(cl, className);
    }

    @Override
    public Activity instantiateActivity(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return delegate != null
            ? delegate.instantiateActivity(cl, className, intent)
            : super.instantiateActivity(cl, className, intent);
    }

    @Override
    public BroadcastReceiver instantiateReceiver(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return delegate != null
            ? delegate.instantiateReceiver(cl, className, intent)
            : super.instantiateReceiver(cl, className, intent);
    }

    @Override
    public Service instantiateService(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return delegate != null
            ? delegate.instantiateService(cl, className, intent)
            : super.instantiateService(cl, className, intent);
    }

    @Override
    public ContentProvider instantiateProvider(ClassLoader cl, String className)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return delegate != null
            ? delegate.instantiateProvider(cl, className)
            : super.instantiateProvider(cl, className);
    }
}
