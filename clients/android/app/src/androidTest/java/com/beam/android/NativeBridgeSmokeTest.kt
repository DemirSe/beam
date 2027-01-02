package com.beam.android

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.beam.android.storage.AppSettings
import com.beam.android.storage.EncryptedProfileStore
import com.beam.android.storage.SettingsStore
import com.beam.android.storage.VlessProfile
import com.beam.android.vpn.BeamNativeBridge
import com.beam.android.vpn.VpnState
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Emulator smoke test: proves libbeam_android.so loads through JNI and the
 * stores work against the real Android Keystore. Runs only on a device
 * (`connectedDebugAndroidTest`).
 */
@RunWith(AndroidJUnit4::class)
class NativeBridgeSmokeTest {

    private val context: Context
        get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun nativeRefreshStateReturnsDisconnectedForUnknownHandle() {
        assertEquals(VpnState.DISCONNECTED, BeamNativeBridge.nativeRefreshState(0L))
    }

    @Test
    fun encryptedProfileStoreRoundTripsThroughKeystore() {
        val store = EncryptedProfileStore(context)
        val previousActiveId = store.getActiveProfileId()
        val profile = VlessProfile(
            id = "smoke-$PROFILE_ID",
            name = "smoke",
            uri = VALID_LINK,
            serverHost = "203.0.113.10",
            serverPort = 8443,
            createdAtMs = 1_700_000_000_000,
        )
        try {
            store.saveProfile(profile)
            store.setActiveProfileId(profile.id)
            assertEquals(profile, store.getProfile(profile.id))
            assertEquals(profile.id, store.getActiveProfileId())
            assertEquals(profile, store.getActiveProfile())
        } finally {
            store.deleteProfile(profile.id)
            // A real device may already have an active profile: put it back so
            // the smoke test never leaves the VPN pointed at another target.
            store.setActiveProfileId(previousActiveId)
        }
        assertFalse(store.listProfiles().any { it.id == profile.id })
    }

    @Test
    fun nativeBridgeIgnoresUnknownHandle() {
        // The service may lose the engine across a restart and keep calling
        // with a stale handle; every entry point must tolerate handle 0.
        BeamNativeBridge.nativeStop(0L)
        BeamNativeBridge.nativeNotifyNetworkChange(0L)
        BeamNativeBridge.nativeNotifyNetworkChangeWithServerIp(0L, null)
        BeamNativeBridge.nativeNotifyNetworkChangeWithServerIp(0L, "203.0.113.10")

        val telemetry = BeamNativeBridge.nativePollTelemetry(0L)
        assertNotNull("nativePollTelemetry returned null for an unknown handle", telemetry)
        assertEquals(0, JSONObject(telemetry!!).optInt("state", -1))
    }

    @Test
    fun settingsStoreRoundTrips() {
        val store = SettingsStore(context)
        val previous = store.load()
        val changed = previous.copy(
            dohUrl = AppSettings.DOH_NEXTDNS,
            rejectQuic = false,
            bypassCidrs = listOf("10.0.0.0/8", "192.168.0.0/16"),
            startOnBoot = true,
        )
        try {
            store.save(changed)
            assertEquals(changed, store.load())
        } finally {
            store.save(previous)
        }
    }

    private companion object {
        private const val PROFILE_ID = "b831381d-6324-4d53-ad4f-8cda48b30811"
        private const val VALID_LINK =
            "beam2://AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw@203.0.113.10:8443" +
                "?sni=whatsapp.net&name=smoke" +
                "&pin=ERERERERERERERERERERERERERERERERERERERERERE"
    }
}
