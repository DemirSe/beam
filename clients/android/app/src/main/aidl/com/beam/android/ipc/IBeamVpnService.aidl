package com.beam.android.ipc;

import com.beam.android.ipc.IBeamStateCallback;
import com.beam.android.ipc.VpnStateSnapshot;

interface IBeamVpnService {
    void connect(String profileId);
    void reconnect(String profileId);
    void disconnect();
    int getState();
    String getStateDetail();
    String getActiveProfileId();
    VpnStateSnapshot getStateSnapshot();
    String getTelemetryJson();
    void registerCallback(IBeamStateCallback callback);
    void unregisterCallback(IBeamStateCallback callback);
}
