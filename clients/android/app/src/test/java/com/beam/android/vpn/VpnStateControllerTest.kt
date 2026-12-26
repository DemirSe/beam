package com.beam.android.vpn

import com.beam.android.vpn.VpnStateController.AdaptiveKeepalive
import com.beam.android.vpn.VpnStateController.Event
import com.beam.android.vpn.VpnStateController.Rejection
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class VpnStateControllerTest {
    private fun VpnStateController.connect(nowMs: Long = 0L): Long = transition(Event.ConnectRequested(), nowMs).snapshot.epoch

    @Test
    fun `initial snapshot is disconnected with active keepalive defaults`() {
        val controller = VpnStateController()
        val snapshot = controller.snapshot()

        assertEquals(VpnState.DISCONNECTED, snapshot.state)
        assertEquals("", snapshot.detail)
        assertEquals(0L, snapshot.epoch)
        assertTrue(snapshot.interactive)
        assertFalse(snapshot.batterySaver)
        assertEquals(25_000L, snapshot.keepaliveIntervalMs)
        assertEquals(15_000L, snapshot.keepaliveTimeoutMs)
        assertEquals("", snapshot.networkKey)
        assertEquals(0L, snapshot.networkSequence)
        assertEquals(0, snapshot.coalescedNetworkChanges)
        assertFalse(snapshot.latestPathInterrupted)

        assertEquals(25_000L, VpnStateController.ACTIVE_KEEPALIVE_INTERVAL_MS)
        assertEquals(120_000L, VpnStateController.SCREEN_OFF_KEEPALIVE_INTERVAL_MS)
        assertEquals(15_000L, VpnStateController.KEEPALIVE_TIMEOUT_MS)
        assertEquals(300L, VpnStateController.DEFAULT_NETWORK_COALESCE_MS)
    }

    @Test
    fun `connect requested enters connecting and issues a new epoch each time`() {
        val controller = VpnStateController()

        val first = controller.transition(Event.ConnectRequested("profile a"), 0L)
        assertTrue(first.accepted)
        assertEquals(Rejection.NONE, first.rejection)
        assertTrue(first.stateChanged)
        assertFalse(first.flagsChanged)
        assertFalse(first.notifyNetworkChange)
        assertEquals(VpnState.CONNECTING, first.snapshot.state)
        assertEquals("profile a", first.snapshot.detail)
        assertEquals(1L, first.snapshot.epoch)

        // Re-requesting connect supersedes the previous attempt and clears detail.
        val second = controller.transition(Event.ConnectRequested(), 1L)
        assertTrue(second.accepted)
        assertTrue(second.stateChanged)
        assertEquals(VpnState.CONNECTING, second.snapshot.state)
        assertEquals("", second.snapshot.detail)
        assertEquals(2L, second.snapshot.epoch)

        val stale = controller.transition(Event.Connected(1L, "old"), 2L)
        assertFalse(stale.accepted)
        assertEquals(Rejection.STALE_EPOCH, stale.rejection)
        assertEquals(second.snapshot, controller.snapshot())
    }

    @Test
    fun `connected and degraded transitions cycle through retrying state`() {
        val controller = VpnStateController()
        val epoch = controller.connect()

        val connected = controller.transition(Event.Connected(epoch, "up"), 0L)
        assertTrue(connected.accepted)
        assertTrue(connected.stateChanged)
        assertEquals(VpnState.CONNECTED, connected.snapshot.state)
        assertEquals("up", connected.snapshot.detail)

        val idempotent = controller.transition(Event.Connected(epoch, "up"), 0L)
        assertTrue(idempotent.accepted)
        assertFalse(idempotent.stateChanged)

        val detailOnly = controller.transition(Event.Connected(epoch, "roamed"), 0L)
        assertTrue(detailOnly.accepted)
        assertTrue(detailOnly.stateChanged)
        assertEquals("roamed", detailOnly.snapshot.detail)

        val degraded = controller.transition(Event.Degraded(epoch, "retrying"), 0L)
        assertTrue(degraded.accepted)
        assertTrue(degraded.stateChanged)
        assertEquals(VpnState.DEGRADED, degraded.snapshot.state)
        assertEquals("retrying", degraded.snapshot.detail)

        val stillDegraded = controller.transition(Event.Degraded(epoch, "retrying"), 0L)
        assertTrue(stillDegraded.accepted)
        assertFalse(stillDegraded.stateChanged)

        val healed = controller.transition(Event.Connected(epoch), 0L)
        assertTrue(healed.accepted)
        assertTrue(healed.stateChanged)
        assertEquals(VpnState.CONNECTED, healed.snapshot.state)
        assertEquals("", healed.snapshot.detail)

        val degradedAgain = controller.transition(Event.Degraded(epoch), 0L)
        assertTrue(degradedAgain.accepted)
        assertEquals(VpnState.DEGRADED, degradedAgain.snapshot.state)
    }

    @Test
    fun `degraded is allowed while connecting but not while disconnected or disconnecting`() {
        val connecting = VpnStateController()
        val connectingEpoch = connecting.connect()
        val degraded = connecting.transition(Event.Degraded(connectingEpoch), 0L)
        assertTrue(degraded.accepted)
        assertEquals(VpnState.DEGRADED, degraded.snapshot.state)

        val idle = VpnStateController()
        val idleDegraded = idle.transition(Event.Degraded(0L), 0L)
        assertFalse(idleDegraded.accepted)
        assertEquals(Rejection.INVALID_STATE, idleDegraded.rejection)
        assertEquals(VpnState.DISCONNECTED, idle.snapshot().state)

        val disconnecting = VpnStateController()
        disconnecting.connect()
        val request = disconnecting.transition(Event.DisconnectRequested(), 0L)
        val rejected = disconnecting.transition(Event.Degraded(request.snapshot.epoch), 0L)
        assertFalse(rejected.accepted)
        assertEquals(Rejection.INVALID_STATE, rejected.rejection)
        assertEquals(VpnState.DISCONNECTING, disconnecting.snapshot().state)
    }

    @Test
    fun `connected is rejected in disconnected and disconnecting states`() {
        val idle = VpnStateController()
        val initial = idle.transition(Event.Connected(0L), 0L)
        assertFalse(initial.accepted)
        assertEquals(Rejection.INVALID_STATE, initial.rejection)
        assertEquals(VpnState.DISCONNECTED, idle.snapshot().state)

        val controller = VpnStateController()
        val epoch = controller.connect()
        val request = controller.transition(Event.DisconnectRequested(), 0L)
        val nextEpoch = request.snapshot.epoch
        assertEquals(epoch + 1L, nextEpoch)

        val matchingButDisconnecting = controller.transition(Event.Connected(nextEpoch), 0L)
        assertFalse(matchingButDisconnecting.accepted)
        assertEquals(Rejection.INVALID_STATE, matchingButDisconnecting.rejection)

        controller.transition(Event.Disconnected(nextEpoch), 0L)
        val disconnected = controller.transition(Event.Connected(nextEpoch), 0L)
        assertFalse(disconnected.accepted)
        assertEquals(Rejection.INVALID_STATE, disconnected.rejection)
        assertEquals(VpnState.DISCONNECTED, controller.snapshot().state)
    }

    @Test
    fun `disconnect requested enters disconnecting and only its epoch can finalize`() {
        val controller = VpnStateController()
        val connectEpoch = controller.connect()
        controller.transition(Event.Connected(connectEpoch, "up"), 0L)

        val request = controller.transition(Event.DisconnectRequested("stopping"), 0L)
        assertTrue(request.accepted)
        assertTrue(request.stateChanged)
        assertEquals(VpnState.DISCONNECTING, request.snapshot.state)
        assertEquals("stopping", request.snapshot.detail)
        val disconnectEpoch = connectEpoch + 1L
        assertEquals(disconnectEpoch, request.snapshot.epoch)

        val staleConnected = controller.transition(Event.Connected(connectEpoch), 0L)
        assertEquals(Rejection.STALE_EPOCH, staleConnected.rejection)
        assertFalse(staleConnected.accepted)

        val staleDisconnected = controller.transition(Event.Disconnected(connectEpoch), 0L)
        assertEquals(Rejection.STALE_EPOCH, staleDisconnected.rejection)
        assertFalse(staleDisconnected.accepted)
        assertEquals(VpnState.DISCONNECTING, controller.snapshot().state)
        assertEquals("stopping", controller.snapshot().detail)

        val finalized = controller.transition(Event.Disconnected(disconnectEpoch, "stopped"), 0L)
        assertTrue(finalized.accepted)
        assertTrue(finalized.stateChanged)
        assertEquals(VpnState.DISCONNECTED, finalized.snapshot.state)
        assertEquals("stopped", finalized.snapshot.detail)
        assertEquals(disconnectEpoch, finalized.snapshot.epoch)
    }

    @Test
    fun `disconnect requested while already disconnected stays disconnected and bumps epoch`() {
        val controller = VpnStateController()
        val before = controller.snapshot()

        val request = controller.transition(Event.DisconnectRequested(), 0L)
        assertTrue(request.accepted)
        assertFalse(request.stateChanged)
        assertEquals(VpnState.DISCONNECTED, request.snapshot.state)
        assertEquals(before.epoch + 1L, request.snapshot.epoch)
        assertEquals(Rejection.STALE_EPOCH, controller.transition(Event.Connected(0L), 0L).rejection)
    }

    @Test
    fun `connect requested supersedes a pending disconnect`() {
        val controller = VpnStateController()
        val firstEpoch = controller.connect()
        val disconnect = controller.transition(Event.DisconnectRequested(), 0L)
        assertEquals(VpnState.DISCONNECTING, disconnect.snapshot.state)
        val disconnectEpoch = disconnect.snapshot.epoch

        val reconnect = controller.transition(Event.ConnectRequested(), 0L)
        assertTrue(reconnect.accepted)
        assertTrue(reconnect.stateChanged)
        assertEquals(VpnState.CONNECTING, reconnect.snapshot.state)
        assertEquals(disconnectEpoch + 1L, reconnect.snapshot.epoch)

        val lateDisconnect = controller.transition(Event.Disconnected(disconnectEpoch), 0L)
        assertFalse(lateDisconnect.accepted)
        assertEquals(Rejection.STALE_EPOCH, lateDisconnect.rejection)

        val lateConnected = controller.transition(Event.Connected(firstEpoch), 0L)
        assertFalse(lateConnected.accepted)
        assertEquals(Rejection.STALE_EPOCH, lateConnected.rejection)

        val current = controller.transition(Event.Connected(reconnect.snapshot.epoch), 0L)
        assertTrue(current.accepted)
        assertEquals(VpnState.CONNECTED, current.snapshot.state)
    }

    @Test
    fun `unexpected disconnected callback with current epoch settles from every live state`() {
        // CONNECTING -> DISCONNECTED
        val connecting = VpnStateController()
        val e1 = connecting.connect()
        val fromConnecting = connecting.transition(Event.Disconnected(e1, "failed"), 0L)
        assertTrue(fromConnecting.accepted)
        assertEquals(VpnState.DISCONNECTED, fromConnecting.snapshot.state)
        assertEquals("failed", fromConnecting.snapshot.detail)

        // CONNECTED -> DISCONNECTED
        val connected = VpnStateController()
        val e2 = connected.connect()
        connected.transition(Event.Connected(e2), 0L)
        val fromConnected = connected.transition(Event.Disconnected(e2, "exited"), 0L)
        assertTrue(fromConnected.accepted)
        assertEquals(VpnState.DISCONNECTED, fromConnected.snapshot.state)
        assertEquals("exited", fromConnected.snapshot.detail)

        // DEGRADED -> DISCONNECTED
        val degraded = VpnStateController()
        val e3 = degraded.connect()
        degraded.transition(Event.Degraded(e3), 0L)
        val fromDegraded = degraded.transition(Event.Disconnected(e3), 0L)
        assertTrue(fromDegraded.accepted)
        assertEquals(VpnState.DISCONNECTED, fromDegraded.snapshot.state)
        assertEquals(e3, fromDegraded.snapshot.epoch)
    }

    @Test
    fun `future or zero epoch callbacks are rejected without mutating snapshot`() {
        val controller = VpnStateController()
        val epoch = controller.connect()
        val before = controller.snapshot()

        val futureConnected = controller.transition(Event.Connected(epoch + 1L), 0L)
        assertFalse(futureConnected.accepted)
        assertEquals(Rejection.STALE_EPOCH, futureConnected.rejection)
        assertEquals(before, futureConnected.snapshot)
        assertEquals(before, controller.snapshot())

        val futureDegraded = controller.transition(Event.Degraded(epoch + 5L), 0L)
        assertEquals(Rejection.STALE_EPOCH, futureDegraded.rejection)
        assertEquals(before, controller.snapshot())

        val futureDisconnected = controller.transition(Event.Disconnected(epoch + 1L), 0L)
        assertEquals(Rejection.STALE_EPOCH, futureDisconnected.rejection)
        assertEquals(before, controller.snapshot())
    }

    @Test
    fun `interactive flag maps adaptive keepalive interval and timeout stays fixed`() {
        val controller = VpnStateController()
        val epoch = controller.connect()

        val screenOff = controller.transition(Event.InteractiveChanged(false), 0L)
        assertTrue(screenOff.accepted)
        assertTrue(screenOff.flagsChanged)
        assertFalse(screenOff.stateChanged)
        assertFalse(screenOff.snapshot.interactive)
        assertEquals(120_000L, screenOff.snapshot.keepaliveIntervalMs)
        assertEquals(15_000L, screenOff.snapshot.keepaliveTimeoutMs)
        assertEquals(VpnState.CONNECTING, screenOff.snapshot.state)
        assertEquals(epoch, screenOff.snapshot.epoch)

        val duplicate = controller.transition(Event.InteractiveChanged(false), 0L)
        assertTrue(duplicate.accepted)
        assertFalse(duplicate.flagsChanged)
        assertEquals(120_000L, duplicate.snapshot.keepaliveIntervalMs)

        val screenOn = controller.transition(Event.InteractiveChanged(true), 0L)
        assertTrue(screenOn.accepted)
        assertTrue(screenOn.flagsChanged)
        assertTrue(screenOn.snapshot.interactive)
        assertEquals(25_000L, screenOn.snapshot.keepaliveIntervalMs)
        assertEquals(15_000L, screenOn.snapshot.keepaliveTimeoutMs)
    }

    @Test
    fun `battery saver flag is tracked without changing the adaptive interval`() {
        val controller = VpnStateController()
        assertEquals(25_000L, controller.snapshot().keepaliveIntervalMs)

        val enabled = controller.transition(Event.BatterySaverChanged(true), 0L)
        assertTrue(enabled.accepted)
        assertTrue(enabled.flagsChanged)
        assertFalse(enabled.stateChanged)
        assertTrue(enabled.snapshot.batterySaver)
        assertEquals(25_000L, enabled.snapshot.keepaliveIntervalMs)
        assertEquals(15_000L, enabled.snapshot.keepaliveTimeoutMs)

        val duplicate = controller.transition(Event.BatterySaverChanged(true), 0L)
        assertTrue(duplicate.accepted)
        assertFalse(duplicate.flagsChanged)

        // Screen-off interval still takes precedence while battery saver is on.
        val off = controller.transition(Event.InteractiveChanged(false), 0L)
        assertEquals(120_000L, off.snapshot.keepaliveIntervalMs)
        assertTrue(off.snapshot.batterySaver)

        val disabled = controller.transition(Event.BatterySaverChanged(false), 0L)
        assertTrue(disabled.flagsChanged)
        assertFalse(disabled.snapshot.batterySaver)
        assertEquals(120_000L, disabled.snapshot.keepaliveIntervalMs)
    }

    @Test
    fun `interactive and battery flags survive lifecycle changes and work while disconnected`() {
        val controller = VpnStateController()
        controller.transition(Event.InteractiveChanged(false), 0L)
        controller.transition(Event.BatterySaverChanged(true), 0L)

        val epoch = controller.connect()
        assertEquals(VpnState.CONNECTING, controller.snapshot().state)
        assertFalse(controller.snapshot().interactive)
        assertTrue(controller.snapshot().batterySaver)
        assertEquals(120_000L, controller.snapshot().keepaliveIntervalMs)

        controller.transition(Event.Connected(epoch), 0L)
        val disconnectEpoch = controller.transition(Event.DisconnectRequested(), 0L).snapshot.epoch
        controller.transition(Event.Disconnected(disconnectEpoch), 0L)

        assertFalse(controller.snapshot().interactive)
        assertTrue(controller.snapshot().batterySaver)
        assertEquals(120_000L, controller.snapshot().keepaliveIntervalMs)
        assertEquals(VpnState.DISCONNECTED, controller.snapshot().state)
    }

    @Test
    fun `custom adaptive keepalive policy is used and validated`() {
        val controller =
            VpnStateController(
                keepalive =
                    AdaptiveKeepalive(
                        activeIntervalMs = 10_000L,
                        screenOffIntervalMs = 60_000L,
                        timeoutMs = 5_000L,
                    ),
            )
        assertEquals(10_000L, controller.snapshot().keepaliveIntervalMs)
        assertEquals(5_000L, controller.snapshot().keepaliveTimeoutMs)

        controller.transition(Event.InteractiveChanged(false), 0L)
        assertEquals(60_000L, controller.snapshot().keepaliveIntervalMs)
        assertEquals(5_000L, controller.snapshot().keepaliveTimeoutMs)

        // Equal active and screen-off intervals are valid, as in the Rust policy.
        val equal =
            AdaptiveKeepalive(
                activeIntervalMs = 120_000L,
                screenOffIntervalMs = 120_000L,
                timeoutMs = 15_000L,
            )
        assertEquals(120_000L, equal.intervalMs(interactive = true))
        assertEquals(120_000L, equal.intervalMs(interactive = false))
    }

    @Test
    fun `adaptive keepalive rejects invalid intervals and timeout`() {
        assertThrows(IllegalArgumentException::class.java) {
            AdaptiveKeepalive(activeIntervalMs = 0L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            AdaptiveKeepalive(screenOffIntervalMs = 0L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            AdaptiveKeepalive(timeoutMs = 0L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            AdaptiveKeepalive(timeoutMs = 120_000L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            AdaptiveKeepalive(timeoutMs = 120_001L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            AdaptiveKeepalive(activeIntervalMs = 120_001L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            VpnStateController(networkCoalesceMs = -1L)
        }
    }

    @Test
    fun `network changed emits the first switch and coalesces rapid switches`() {
        val controller = VpnStateController(networkCoalesceMs = 300L)
        val epoch = controller.connect()

        val first =
            controller.transition(
                Event.NetworkChanged(epoch, networkKey = "wifi-1", pathInterrupted = false),
                1_000L,
            )
        assertTrue(first.accepted)
        assertTrue(first.notifyNetworkChange)
        assertFalse(first.stateChanged)
        assertFalse(first.flagsChanged)
        assertEquals(1L, first.snapshot.networkSequence)
        assertEquals(0, first.snapshot.coalescedNetworkChanges)
        assertEquals("wifi-1", first.snapshot.networkKey)
        assertFalse(first.snapshot.latestPathInterrupted)
        assertEquals(VpnState.CONNECTING, first.snapshot.state)

        val inside =
            controller.transition(
                Event.NetworkChanged(epoch, networkKey = "cell-1", pathInterrupted = true),
                1_100L,
            )
        assertTrue(inside.accepted)
        assertFalse(inside.notifyNetworkChange)
        assertEquals(1L, inside.snapshot.networkSequence)
        assertEquals(1, inside.snapshot.coalescedNetworkChanges)
        assertEquals("cell-1", inside.snapshot.networkKey)
        assertTrue(inside.snapshot.latestPathInterrupted)

        val justBeforeBoundary =
            controller.transition(
                Event.NetworkChanged(epoch, networkKey = "wifi-2", pathInterrupted = false),
                1_299L,
            )
        assertFalse(justBeforeBoundary.notifyNetworkChange)
        assertEquals(1L, justBeforeBoundary.snapshot.networkSequence)
        assertEquals(2, justBeforeBoundary.snapshot.coalescedNetworkChanges)
        assertEquals("wifi-2", justBeforeBoundary.snapshot.networkKey)

        // Exactly at the window boundary a new switch is emitted.
        val boundary =
            controller.transition(
                Event.NetworkChanged(epoch, networkKey = "cell-2", pathInterrupted = true),
                1_300L,
            )
        assertTrue(boundary.accepted)
        assertTrue(boundary.notifyNetworkChange)
        assertEquals(2L, boundary.snapshot.networkSequence)
        assertEquals(0, boundary.snapshot.coalescedNetworkChanges)
        assertEquals("cell-2", boundary.snapshot.networkKey)
        assertTrue(boundary.snapshot.latestPathInterrupted)

        val nextWindow =
            controller.transition(
                Event.NetworkChanged(epoch, networkKey = "wifi-3"),
                1_301L,
            )
        assertFalse(nextWindow.notifyNetworkChange)
        assertEquals(2L, nextWindow.snapshot.networkSequence)
        assertEquals(1, nextWindow.snapshot.coalescedNetworkChanges)
        assertFalse(nextWindow.snapshot.latestPathInterrupted)

        val afterQuiet =
            controller.transition(
                Event.NetworkChanged(epoch, networkKey = "cell-3"),
                1_601L,
            )
        assertTrue(afterQuiet.notifyNetworkChange)
        assertEquals(3L, afterQuiet.snapshot.networkSequence)
        assertEquals(0, afterQuiet.snapshot.coalescedNetworkChanges)
    }

    @Test
    fun `network coalesce window of zero emits every switch`() {
        val controller = VpnStateController(networkCoalesceMs = 0L)
        val epoch = controller.connect()

        val first = controller.transition(Event.NetworkChanged(epoch, "wifi"), 1_000L)
        val second = controller.transition(Event.NetworkChanged(epoch, "cell"), 1_000L)

        assertTrue(first.notifyNetworkChange)
        assertTrue(second.notifyNetworkChange)
        assertEquals(1L, first.snapshot.networkSequence)
        assertEquals(2L, second.snapshot.networkSequence)
        assertEquals(0, second.snapshot.coalescedNetworkChanges)
        assertEquals("cell", second.snapshot.networkKey)
    }

    @Test
    fun `backwards network clock emits conservatively instead of coalescing`() {
        val controller = VpnStateController(networkCoalesceMs = 300L)
        val epoch = controller.connect()
        controller.transition(Event.NetworkChanged(epoch, "wifi"), 1_000L)

        val regressed = controller.transition(Event.NetworkChanged(epoch, "cell"), 900L)
        assertTrue(regressed.notifyNetworkChange)
        assertEquals(2L, regressed.snapshot.networkSequence)
        assertEquals(0, regressed.snapshot.coalescedNetworkChanges)
    }

    @Test
    fun `network changes are accepted while active and rejected otherwise`() {
        val controller = VpnStateController(networkCoalesceMs = 0L)
        val epoch = controller.connect()

        assertTrue(controller.transition(Event.NetworkChanged(epoch, "connecting"), 0L).accepted)

        controller.transition(Event.Connected(epoch), 0L)
        assertTrue(controller.transition(Event.NetworkChanged(epoch, "connected"), 1L).notifyNetworkChange)

        controller.transition(Event.Degraded(epoch), 0L)
        assertTrue(controller.transition(Event.NetworkChanged(epoch, "degraded"), 2L).notifyNetworkChange)

        val disconnectEpoch = controller.transition(Event.DisconnectRequested(), 0L).snapshot.epoch
        val whileDisconnecting =
            controller.transition(
                Event.NetworkChanged(disconnectEpoch, "disconnecting"),
                3L,
            )
        assertFalse(whileDisconnecting.accepted)
        assertEquals(Rejection.INVALID_STATE, whileDisconnecting.rejection)

        controller.transition(Event.Disconnected(disconnectEpoch), 0L)
        val whileDisconnected =
            controller.transition(
                Event.NetworkChanged(disconnectEpoch, "disconnected"),
                4L,
            )
        assertFalse(whileDisconnected.accepted)
        assertEquals(Rejection.INVALID_STATE, whileDisconnected.rejection)
        assertEquals(3L, controller.snapshot().networkSequence)
    }

    @Test
    fun `stale epoch network changes are rejected without affecting coalescing`() {
        val controller = VpnStateController(networkCoalesceMs = 300L)
        val epoch = controller.connect()
        controller.transition(Event.NetworkChanged(epoch, "wifi"), 1_000L)
        val before = controller.snapshot()

        val stale = controller.transition(Event.NetworkChanged(epoch - 1L, "old"), 1_001L)
        assertFalse(stale.accepted)
        assertEquals(Rejection.STALE_EPOCH, stale.rejection)
        assertFalse(stale.notifyNetworkChange)
        assertEquals(before, stale.snapshot)
        assertEquals(before, controller.snapshot())

        val future = controller.transition(Event.NetworkChanged(epoch + 1L, "future"), 2_000L)
        assertFalse(future.accepted)
        assertEquals(Rejection.STALE_EPOCH, future.rejection)
        assertEquals(before, controller.snapshot())

        // The rejected callbacks did not extend or reset the window.
        val stillCoalesced = controller.transition(Event.NetworkChanged(epoch, "cell"), 1_100L)
        assertFalse(stillCoalesced.notifyNetworkChange)
        assertEquals(1, stillCoalesced.snapshot.coalescedNetworkChanges)
        assertEquals(1L, stillCoalesced.snapshot.networkSequence)
    }

    @Test
    fun `connect and disconnect reset the network coalesce window and metadata`() {
        val controller = VpnStateController(networkCoalesceMs = 300L)
        val firstEpoch = controller.connect()
        val emitted =
            controller.transition(
                Event.NetworkChanged(firstEpoch, "wifi", pathInterrupted = true),
                1_000L,
            )
        assertTrue(emitted.notifyNetworkChange)
        assertEquals(1L, emitted.snapshot.networkSequence)

        val disconnect = controller.transition(Event.DisconnectRequested(), 0L)
        assertEquals("", disconnect.snapshot.networkKey)
        assertEquals(0, disconnect.snapshot.coalescedNetworkChanges)
        assertFalse(disconnect.snapshot.latestPathInterrupted)
        // Sequence stays monotonic across lifecycle boundaries.
        assertEquals(1L, disconnect.snapshot.networkSequence)

        val reconnect = controller.transition(Event.ConnectRequested(), 0L)
        val newEpoch = reconnect.snapshot.epoch
        assertEquals("", reconnect.snapshot.networkKey)

        // Within 300 ms of the old notification, the new epoch still emits.
        val fresh =
            controller.transition(
                Event.NetworkChanged(newEpoch, "cell", pathInterrupted = true),
                1_001L,
            )
        assertTrue(fresh.accepted)
        assertTrue(fresh.notifyNetworkChange)
        assertEquals(2L, fresh.snapshot.networkSequence)
        assertEquals(0, fresh.snapshot.coalescedNetworkChanges)
        assertEquals("cell", fresh.snapshot.networkKey)
        assertTrue(fresh.snapshot.latestPathInterrupted)

        // Coalesce again inside the new window.
        val coalesced =
            controller.transition(
                Event.NetworkChanged(newEpoch, "wifi-again"),
                1_050L,
            )
        assertFalse(coalesced.notifyNetworkChange)
        assertEquals(1, coalesced.snapshot.coalescedNetworkChanges)

        val finalized = controller.transition(Event.Disconnected(newEpoch), 0L)
        assertEquals("", finalized.snapshot.networkKey)
        assertEquals(0, finalized.snapshot.coalescedNetworkChanges)
        assertFalse(finalized.snapshot.latestPathInterrupted)
        assertEquals(2L, finalized.snapshot.networkSequence)
    }

    @Test
    fun `network changes do not alter lifecycle state or epoch`() {
        val controller = VpnStateController()
        val epoch = controller.connect()
        controller.transition(Event.Connected(epoch, "up"), 0L)
        val before = controller.snapshot()

        val result = controller.transition(Event.NetworkChanged(epoch, "cell"), 0L)
        assertTrue(result.accepted)
        assertFalse(result.stateChanged)
        assertFalse(result.flagsChanged)
        assertEquals(VpnState.CONNECTED, result.snapshot.state)
        assertEquals("up", result.snapshot.detail)
        assertEquals(epoch, result.snapshot.epoch)
        assertEquals(before.keepaliveIntervalMs, result.snapshot.keepaliveIntervalMs)
        assertEquals(before.networkSequence + 1L, result.snapshot.networkSequence)
    }

    @Test
    fun `stale callbacks of every kind leave snapshot untouched`() {
        val controller = VpnStateController()
        val epoch = controller.connect()
        controller.transition(Event.Connected(epoch, "up"), 0L)
        val disconnectEpoch = controller.transition(Event.DisconnectRequested(), 0L).snapshot.epoch
        val before = controller.snapshot()

        val staleEvents =
            listOf(
                Event.Connected(epoch),
                Event.Degraded(epoch),
                Event.Disconnected(epoch, "stale"),
                Event.NetworkChanged(epoch, "stale"),
            )
        for (event in staleEvents) {
            val result = controller.transition(event, 10_000L)
            assertFalse("$event must be rejected", result.accepted)
            assertEquals(Rejection.STALE_EPOCH, result.rejection)
            assertEquals(before, result.snapshot)
            assertEquals(before, controller.snapshot())
        }
        assertEquals(disconnectEpoch, controller.snapshot().epoch)
        assertEquals(VpnState.DISCONNECTING, controller.snapshot().state)
    }

    @Test
    fun `concurrent connect requests serialize without losing epochs`() {
        val controller = VpnStateController()
        val threads = 4
        val perThread = 250
        val pool = Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        val acceptedEpochs = Collections.synchronizedList(mutableListOf<Long>())
        try {
            val futures =
                (0 until threads).map {
                    pool.submit(
                        Runnable {
                            start.await()
                            repeat(perThread) {
                                val result = controller.transition(Event.ConnectRequested(), 0L)
                                check(result.accepted)
                                acceptedEpochs.add(result.snapshot.epoch)
                            }
                        },
                    )
                }
            start.countDown()
            futures.forEach { it.get(10, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
        }

        val total = threads * perThread
        assertEquals(total, acceptedEpochs.size)
        assertEquals((1L..total.toLong()).toList(), acceptedEpochs.sorted())
        val snapshot = controller.snapshot()
        assertEquals(total.toLong(), snapshot.epoch)
        assertEquals(VpnState.CONNECTING, snapshot.state)
    }

    @Test
    fun `concurrent readers and writers keep published snapshots consistent`() {
        val controller = VpnStateController()
        val epoch = controller.connect()
        val threads = 6
        val pool = Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        try {
            val writers =
                (0 until 4).map { writer ->
                    pool.submit(
                        Runnable {
                            start.await()
                            repeat(400) { i ->
                                when ((i + writer) % 4) {
                                    0 -> {
                                        controller.transition(
                                            Event.InteractiveChanged(i % 2 == 0),
                                            i.toLong(),
                                        )
                                    }

                                    1 -> {
                                        controller.transition(
                                            Event.BatterySaverChanged((i + writer) % 3 == 0),
                                            i.toLong(),
                                        )
                                    }

                                    2 -> {
                                        controller.transition(
                                            Event.NetworkChanged(epoch, "net-$writer-$i"),
                                            i * 10L,
                                        )
                                    }

                                    else -> {
                                        val stale =
                                            controller.transition(
                                                Event.Connected(epoch - 1L),
                                                i.toLong(),
                                            )
                                        check(!stale.accepted)
                                        check(stale.rejection == Rejection.STALE_EPOCH)
                                    }
                                }
                            }
                        },
                    )
                }
            val readers =
                (0 until 2).map {
                    pool.submit(
                        Runnable {
                            start.await()
                            repeat(4_000) {
                                val snapshot = controller.snapshot()
                                check(snapshot.state in VpnState.DISCONNECTED..VpnState.DISCONNECTING)
                                check(snapshot.epoch == epoch)
                                check(
                                    snapshot.keepaliveIntervalMs ==
                                        if (snapshot.interactive) {
                                            25_000L
                                        } else {
                                            120_000L
                                        },
                                )
                                check(snapshot.keepaliveTimeoutMs == 15_000L)
                                check(snapshot.coalescedNetworkChanges >= 0)
                                check(snapshot.networkSequence >= 0L)
                            }
                        },
                    )
                }
            start.countDown()
            (writers + readers).forEach { it.get(10, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
        }

        val final = controller.snapshot()
        assertEquals(epoch, final.epoch)
        assertEquals(VpnState.CONNECTING, final.state)
        assertTrue(final.networkSequence >= 1L)
    }
}
