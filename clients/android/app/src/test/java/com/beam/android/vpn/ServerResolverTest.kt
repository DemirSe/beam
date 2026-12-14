package com.beam.android.vpn

import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ServerResolverTest {

    @Test
    fun `pickResolvedAddress prefers IPv4 when ipv4Only is enabled and falls back to IPv6`() {
        val v6 = InetAddress.getByName("2001:db8::1")
        val v4 = InetAddress.getByName("203.0.113.10")

        assertEquals(v4.hostAddress, ServerResolver.pickResolvedAddress(listOf(v6, v4), ipv4Only = true))
        // NAT64/DNS64 IPv6-only cellular fallback: returns IPv6 when no IPv4 is present.
        assertEquals(v6.hostAddress, ServerResolver.pickResolvedAddress(listOf(v6), ipv4Only = true))
        // Dual-stack mode keeps resolver order.
        assertEquals(v6.hostAddress, ServerResolver.pickResolvedAddress(listOf(v6, v4), ipv4Only = false))
        assertNull(ServerResolver.pickResolvedAddress(emptyList(), ipv4Only = true))
        assertNull(ServerResolver.pickResolvedAddress(null, ipv4Only = true))
    }

    @Test
    fun `pickResolvedAddresses returns every usable candidate deduplicated`() {
        val v6 = InetAddress.getByName("2001:db8::1")
        val v4a = InetAddress.getByName("203.0.113.10")
        val v4b = InetAddress.getByName("198.51.100.20")

        // Dual-stack keeps resolver order and drops duplicates.
        assertEquals(
            listOf(v6.hostAddress, v4a.hostAddress, v4b.hostAddress),
            ServerResolver.pickResolvedAddresses(listOf(v6, v4a, v4a, v4b), ipv4Only = false),
        )
        // IPv4-only keeps IPv4 when any IPv4 answer exists.
        assertEquals(
            listOf(v4a.hostAddress, v4b.hostAddress),
            ServerResolver.pickResolvedAddresses(listOf(v6, v4a, v4b), ipv4Only = true),
        )
        // IPv6-only fallback stays usable (NAT64/DNS64 networks).
        assertEquals(
            listOf(v6.hostAddress),
            ServerResolver.pickResolvedAddresses(listOf(v6), ipv4Only = true),
        )
        assertTrue(ServerResolver.pickResolvedAddresses(emptyList(), ipv4Only = true).isEmpty())
        assertTrue(ServerResolver.pickResolvedAddresses(null, ipv4Only = true).isEmpty())
        // The native Happy Eyeballs cap is 16 candidates.
        val many = (1..20).map { InetAddress.getByName("203.0.113.$it") }
        assertEquals(16, ServerResolver.pickResolvedAddresses(many, ipv4Only = false).size)
    }

    @Test
    fun `resolveAllWith returns every candidate and null on error`() = runBlocking {
        val v6 = InetAddress.getByName("2001:db8::1")
        val v4 = InetAddress.getByName("203.0.113.10")
        val resolved = ServerResolver.resolveAllWith("example.com", ipv4Only = false) { _, onAnswer, _ ->
            onAnswer(listOf(v6, v4))
            return@resolveAllWith {}
        }
        assertEquals(listOf(v6.hostAddress, v4.hostAddress), resolved)

        val failed = ServerResolver.resolveAllWith("example.com", ipv4Only = false) { _, _, onError ->
            onError()
            return@resolveAllWith {}
        }
        assertNull(failed)

        // An empty DNS answer is "no usable candidate": null, like an error.
        val empty = ServerResolver.resolveAllWith("example.com", ipv4Only = false) { _, onAnswer, _ ->
            onAnswer(emptyList())
            return@resolveAllWith {}
        }
        assertNull(empty)
    }

    @Test
    fun `resolveWith returns resolved address and null on error`() = runBlocking {
        val v4 = InetAddress.getByName("203.0.113.10")
        val resolved = ServerResolver.resolveWith("example.com", ipv4Only = true) { _, onAnswer, _ ->
            onAnswer(listOf(v4))
            return@resolveWith {}
        }
        assertEquals("203.0.113.10", resolved)

        val failed = ServerResolver.resolveWith("example.com", ipv4Only = true) { _, _, onError ->
            onError()
            return@resolveWith {}
        }
        assertNull(failed)
    }

    @Test
    fun `resolveWith invokes cancellation hook when timed out`() = runBlocking {
        val cancelled = AtomicBoolean(false)
        val result = withTimeoutOrNull(25L) {
            ServerResolver.resolveWith("stalled.invalid", ipv4Only = true) { _, _, _ ->
                { cancelled.set(true) }
            }
        }
        assertNull(result)
        assertTrue("CancellationSignal hook must fire on timeout", cancelled.get())
    }
}
