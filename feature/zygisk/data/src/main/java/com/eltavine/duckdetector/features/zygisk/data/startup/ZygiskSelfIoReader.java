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

import android.os.Process;
import android.system.Os;
import android.system.OsConstants;
import java.io.FileDescriptor;
import java.nio.charset.StandardCharsets;

final class ZygiskSelfIoReader {
    static final class IoCounters {
        final long syscr;
        final long rchar;

        IoCounters(long syscr, long rchar) {
            this.syscr = syscr;
            this.rchar = rchar;
        }
    }

    private ZygiskSelfIoReader() {
    }

    static String readSelfIoText() throws Exception {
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

    static IoCounters parseIoText(String text) {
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

    private static long parseLongOrInvalid(String value) {
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException ignored) {
            return -1L;
        }
    }
}
