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

package com.eltavine.duckdetector.features.zygisk.data.startup;

import android.app.AppComponentFactory;
import android.app.Application;
import java.util.concurrent.atomic.AtomicBoolean;

public final class ZygiskEarlyIoComponentFactory extends AppComponentFactory {
    interface IoTextSupplier {
        String read() throws Exception;
    }

    private static final AtomicBoolean CAPTURED = new AtomicBoolean(false);
    private static volatile long earlySyscr = -1L;
    private static volatile long earlyRchar = -1L;
    private static volatile String earlyError = null;

    public ZygiskEarlyIoComponentFactory() {
        super();
        captureAtAppComponentFactory();
    }

    /**
     * Captures the pre-component /proc/self/io snapshot for startup read helper processes.
     * SDK hosts that keep their own {@link AppComponentFactory} may call this from their
     * factory constructor to opt into early snapshot collection.
     */
    public static void captureAtAppComponentFactory() {
        captureIfReadHelper(Application.getProcessName(), ZygiskSelfIoReader::readSelfIoText);
    }

    public static boolean hasCapturedSnapshot() {
        return CAPTURED.get();
    }

    public static long getEarlySyscr() {
        return earlySyscr;
    }

    public static long getEarlyRchar() {
        return earlyRchar;
    }

    public static String getEarlyError() {
        return earlyError;
    }

    static void captureIfReadHelper(String processName, IoTextSupplier reader) {
        if (processName == null || !processName.contains(":zygisk_read_")) {
            return;
        }
        if (!CAPTURED.compareAndSet(false, true)) {
            return;
        }
        try {
            ZygiskSelfIoReader.IoCounters counters = ZygiskSelfIoReader.parseIoText(reader.read());
            earlySyscr = counters.syscr;
            earlyRchar = counters.rchar;
        } catch (Throwable error) {
            earlyError = error.getMessage() != null ? error.getMessage() : "early /proc/self/io read failed";
        }
    }

    static void resetForTest() {
        CAPTURED.set(false);
        earlySyscr = -1L;
        earlyRchar = -1L;
        earlyError = null;
    }
}
