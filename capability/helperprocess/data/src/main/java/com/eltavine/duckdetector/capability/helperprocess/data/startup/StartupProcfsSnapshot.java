// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.capability.helperprocess.data.startup;

import android.os.Process;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;

/** Immutable factory-time metadata. The helper never opens either file or infers a reader. */
public final class StartupProcfsSnapshot {
    public enum Failure { REFERENCE_MISSING, PERMISSION_LIMITED, UNAVAILABLE }

    public static final class Node {
        public final long device;
        public final long inode;
        public final long ctimeNs;

        Node(long device, long inode, long seconds, long nanos) {
            if (seconds <= 0 || nanos < 0 || nanos >= 1_000_000_000L || inode <= 0) {
                throw new IllegalArgumentException("Invalid procfs metadata");
            }
            this.device = device;
            this.inode = inode;
            this.ctimeNs = Math.addExact(Math.multiplyExact(seconds, 1_000_000_000L), nanos);
        }
    }

    interface Reader {
        Node stat(String path) throws ErrnoException;
    }

    public final int pid;
    public final Node reference;
    public final Node maps;
    public final Failure failure;
    public final int errno;

    private StartupProcfsSnapshot(int pid, Node reference, Node maps, Failure failure, int errno) {
        this.pid = pid;
        this.reference = reference;
        this.maps = maps;
        this.failure = failure;
        this.errno = errno;
    }

    static StartupProcfsSnapshot capture() {
        return capture(Process.myPid(), path -> {
            StructStat stat = Os.stat(path);
            if (!OsConstants.S_ISREG(stat.st_mode)) {
                throw new IllegalArgumentException("Expected a procfs file");
            }
            return new Node(stat.st_dev, stat.st_ino, stat.st_ctim.tv_sec, stat.st_ctim.tv_nsec);
        });
    }

    static StartupProcfsSnapshot capture(int pid, Reader reader) {
        Node reference = null;
        try {
            // Lookup itself may instantiate the inode. Do not touch maps without a reference.
            reference = reader.stat("/proc/self/numa_maps");
            Node maps = reader.stat("/proc/self/maps");
            if (reference.device != maps.device || reference.inode == maps.inode) {
                return new StartupProcfsSnapshot(pid, reference, null, Failure.UNAVAILABLE, 0);
            }
            return new StartupProcfsSnapshot(pid, reference, maps, null, 0);
        } catch (ErrnoException error) {
            Failure reason = Failure.UNAVAILABLE;
            if (error.errno == OsConstants.EACCES || error.errno == OsConstants.EPERM) {
                reason = Failure.PERMISSION_LIMITED;
            } else if (reference == null && error.errno == OsConstants.ENOENT) {
                reason = Failure.REFERENCE_MISSING;
            }
            return new StartupProcfsSnapshot(pid, reference, null, reason, error.errno);
        } catch (SecurityException denied) {
            return new StartupProcfsSnapshot(pid, reference, null, Failure.PERMISSION_LIMITED, 0);
        } catch (RuntimeException invalid) {
            return new StartupProcfsSnapshot(pid, reference, null, Failure.UNAVAILABLE, 0);
        }
    }
}
