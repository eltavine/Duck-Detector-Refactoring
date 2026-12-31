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

package com.eltavine.duckdetector.capability.helperprocess.data.startup;

import android.app.Application;
import android.os.Process;
import android.system.Os;
import android.system.OsConstants;
import java.io.FileDescriptor;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

public final class StartupEarlyIoCapture {
    public interface IoTextSupplier {
        String read() throws Exception;
    }

    public static final class IoCounters {
        public final long syscr;
        public final long rchar;

        public IoCounters(long syscr, long rchar) {
            this.syscr = syscr;
            this.rchar = rchar;
        }
    }

    private static final AtomicBoolean CAPTURED = new AtomicBoolean(false);
    private static volatile long earlySyscr = -1L;
    private static volatile long earlyRchar = -1L;
    private static volatile String earlyError = null;

    private static final AtomicReference<StartupProcfsSnapshot> PROCFS = new AtomicReference<>();

    private StartupEarlyIoCapture() {
    }

    public static void captureAtAppComponentFactory() {
        String processName;
        try {
            processName = Application.getProcessName();
        } catch (Throwable ignored) {
            return;
        }
        captureForFactory(processName, StartupEarlyIoCapture::readSelfIoText, StartupProcfsSnapshot::capture);
    }

    static void captureForFactory(String name, IoTextSupplier io, Supplier<StartupProcfsSnapshot> metadata) {
        if (!captureOnce(name, io) || !isTimingHelper(name)) return;
        // Keep the existing early I/O boundary ahead of optional metadata collection.
        try {
            PROCFS.set(metadata.get());
        } catch (RuntimeException | LinkageError unavailable) {
            // A missing optional snapshot must not abort factory construction or erase I/O.
            PROCFS.set(null);
        }
    }

    private static boolean isTimingHelper(String name) {
        // ActiveServices may append the isolated service instance after a second colon.
        int first = name.indexOf(':');
        if (first <= 0) return false;
        int end = name.indexOf(':', first + 1);
        String role = name.substring(first + 1, end < 0 ? name.length() : end);
        return role.equals("zygisk_read_ord1") || role.equals("zygisk_read_ord2")
                || role.equals("zygisk_read_iso1") || role.equals("zygisk_read_iso2")
                || role.equals("zygisk_read_az1") || role.equals("zygisk_read_az2");
    }

    /** A second binding to a live process must not replay its cold-start measurement. */
    public static StartupProcfsSnapshot takeProcfsSnapshot() {
        return PROCFS.getAndSet(null);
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

    public static void captureIfReadHelper(String processName, IoTextSupplier reader) {
        captureOnce(processName, reader);
    }

    private static boolean captureOnce(String processName, IoTextSupplier reader) {
        if (processName == null || !processName.contains(":zygisk_read_")) {
            return false;
        }
        if (!CAPTURED.compareAndSet(false, true)) {
            return false;
        }
        try {
            IoCounters counters = parseIoText(reader.read());
            earlySyscr = counters.syscr;
            earlyRchar = counters.rchar;
        } catch (Throwable error) {
            earlyError = error.getMessage() != null ? error.getMessage() : "early /proc/self/io read failed";
        }
        return true;
    }

    public static String readSelfIoText() throws Exception {
        int flags = OsConstants.O_RDONLY | OsConstants.O_CLOEXEC;
        byte[] buffer = new byte[1024];
        long original = Os.prctl(OsConstants.PR_GET_DUMPABLE, 0, 0, 0, 0);
        FileDescriptor fd;
        if (original == 0L) {
            Os.prctl(OsConstants.PR_SET_DUMPABLE, 1, 0, 0, 0);
            try {
                fd = Os.open("/proc/self/io", flags, 0);
            } finally {
                try {
                    Os.prctl(OsConstants.PR_SET_DUMPABLE, 0, 0, 0, 0);
                } catch (Exception restoreError) {
                    Process.killProcess(Process.myPid());
                    throw restoreError;
                }
            }
        } else {
            fd = Os.open("/proc/self/io", flags, 0);
        }
        int count;
        try {
            count = Os.read(fd, buffer, 0, buffer.length);
        } finally {
            try {
                Os.close(fd);
            } catch (Exception ignored) {
            }
        }
        if (count <= 0 || count >= buffer.length || buffer[count - 1] != '\n') {
            throw new IllegalStateException("Incomplete /proc/self/io");
        }
        return new String(buffer, 0, count, StandardCharsets.US_ASCII);
    }

    public static IoCounters parseIoText(String text) {
        long parsedSyscr = -1L;
        long parsedRchar = -1L;
        int start = 0;
        int length = text.length();
        while (start < length) {
            int end = text.indexOf('\n', start);
            if (end < 0) {
                end = length;
            }
            String line = text.substring(start, end).trim();
            if (line.startsWith("syscr:")) {
                parsedSyscr = parseLongOrInvalid(line.substring(6).trim());
            } else if (line.startsWith("rchar:")) {
                parsedRchar = parseLongOrInvalid(line.substring(6).trim());
            }
            start = end + 1;
        }
        return new IoCounters(parsedSyscr, parsedRchar);
    }

    public static void resetForTest() {
        CAPTURED.set(false);
        earlySyscr = -1L;
        earlyRchar = -1L;
        earlyError = null;
        PROCFS.set(null);
    }

    private static long parseLongOrInvalid(String value) {
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException ignored) {
            return -1L;
        }
    }
}
