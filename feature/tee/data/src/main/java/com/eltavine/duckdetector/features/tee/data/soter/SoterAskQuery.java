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

package com.eltavine.duckdetector.features.tee.data.soter;

import android.os.Process;
import android.os.RemoteException;
import com.tencent.soter.core.sotercore.SoterCoreTreble;
import com.tencent.soter.soterserver.ISoterService;

/** SDK 2.0.7: preserve the distinction between a false service reply and transport failure. */
final class SoterAskQuery extends SoterCoreTreble {
    private SoterAskQuery() {}

    static Boolean read(int callerUid) {
        if (callerUid != Process.myUid() || uid != callerUid) return null;
        ISoterService service = mSoterService;
        if (service == null || !service.asBinder().isBinderAlive()) return null;
        try {
            boolean exists = service.hasAskAlready(callerUid);
            return service == mSoterService && uid == callerUid ? exists : null;
        } catch (RemoteException | RuntimeException failure) {
            return null;
        }
    }
    static Boolean readAuth(int callerUid, String alias) {
        if (callerUid != Process.myUid() || uid != callerUid) return null;
        ISoterService service = mSoterService;
        if (service == null || !service.asBinder().isBinderAlive()) return null;
        try {
            boolean exists = service.hasAuthKey(callerUid, alias);
            return service == mSoterService && uid == callerUid ? exists : null;
        } catch (RemoteException | RuntimeException failure) {
            return null;
        }
    }

    // Called only by the standalone app in its exclusive main-process UID.
    // There is no atomic create-if-absent operation: do not retry a failed call
    // or use the UID-wide removeAllAuthKey for cleanup.
    static Boolean provisionAbsent(int callerUid) {
        if (callerUid != Process.myUid() || uid != callerUid) return null;
        ISoterService service = mSoterService;
        if (service == null || !service.asBinder().isBinderAlive()) return null;
        try {
            if (service.hasAskAlready(callerUid)) return true;
            if (service != mSoterService || uid != callerUid) return null;
            if (service.generateAppSecureKey(callerUid) != 0) return false;
            return service == mSoterService && uid == callerUid
                ? service.hasAskAlready(callerUid) : null;
        } catch (RemoteException | RuntimeException failure) {
            return null;
        }
    }

    // Recovery only, never routine cleanup or a shared/SDK host UID.
    static Boolean resetForRetry(int callerUid) {
        if (callerUid != Process.myUid() || uid != callerUid) return null;
        ISoterService service = mSoterService;
        if (service == null || !service.asBinder().isBinderAlive()) return null;
        try {
            if (!service.hasAskAlready(callerUid)) return null;
            if (service != mSoterService || uid != callerUid) return null;
            boolean removed = service.removeAllAuthKey(callerUid) == 0;
            return service == mSoterService && uid == callerUid ? removed : null;
        } catch (RemoteException | RuntimeException failure) {
            return null;
        }
    }
}
