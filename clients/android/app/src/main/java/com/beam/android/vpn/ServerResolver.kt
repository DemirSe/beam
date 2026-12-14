package com.beam.android.vpn

import android.net.DnsResolver
import android.net.Network
import android.os.CancellationSignal
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

/**
 * Cancellable server hostname resolver backed by Android's async [DnsResolver]
 * (API 29+; guaranteed on minSdk 31).
 *
 * Uses the 6-argument `FLAG_EMPTY` query so NAT64/DNS64 synthesis works on
 * IPv6-only cellular networks even when `ipv4Only` is enabled, then prefers
 * IPv4 via [pickResolvedAddress].
 */
object ServerResolver {

    private val ioExecutor: Executor = Dispatchers.IO.asExecutor()

    /** Resolves [host] on [network] (or the default network when null). */
    suspend fun resolve(
        host: String,
        ipv4Only: Boolean,
        network: Network? = null,
    ): String? = resolveWith(host, ipv4Only, networkStartQuery(network))

    /**
     * Resolves [host] on [network] to every usable candidate address, for
     * Happy Eyeballs. Returns null on error, timeout, or an empty answer:
     * null uniformly means "no usable candidate".
     */
    suspend fun resolveAll(
        host: String,
        ipv4Only: Boolean,
        network: Network? = null,
    ): List<String>? = resolveAllWith(host, ipv4Only, networkStartQuery(network))

    private fun networkStartQuery(
        network: Network?,
    ): (
        host: String,
        onAddresses: (List<InetAddress>) -> Unit,
        onError: () -> Unit,
    ) -> () -> Unit = { targetHost, onAddresses, onError ->
        val signal = CancellationSignal()
        val callback = object : DnsResolver.Callback<List<InetAddress>> {
            override fun onAnswer(answer: List<InetAddress>, rcode: Int) {
                onAddresses(answer)
            }

            override fun onError(error: DnsResolver.DnsException) {
                onError()
            }
        }
        try {
            DnsResolver.getInstance().query(
                network,
                targetHost,
                DnsResolver.FLAG_EMPTY,
                ioExecutor,
                signal,
                callback,
            )
        } catch (_: Throwable) {
            onError()
        }
        signal::cancel
    }

    /**
     * Pure coroutine driver for [resolve] so JVM unit tests can verify address
     * selection and cancellation without an Android [DnsResolver] instance.
     */
    internal suspend fun resolveWith(
        host: String,
        ipv4Only: Boolean,
        startQuery: (
            host: String,
            onAddresses: (List<InetAddress>) -> Unit,
            onError: () -> Unit,
        ) -> () -> Unit,
    ): String? = resolveWithTransform(host, startQuery) { addresses ->
        pickResolvedAddress(addresses, ipv4Only)
    }

    /** Pure driver for [resolveAll]; see [resolveWith]. */
    internal suspend fun resolveAllWith(
        host: String,
        ipv4Only: Boolean,
        startQuery: (
            host: String,
            onAddresses: (List<InetAddress>) -> Unit,
            onError: () -> Unit,
        ) -> () -> Unit,
    ): List<String>? = resolveWithTransform(host, startQuery) { addresses ->
        // An empty answer maps to null, matching the error/timeout result,
        // so callers never need a separate emptiness check.
        pickResolvedAddresses(addresses, ipv4Only).takeIf { it.isNotEmpty() }
    }

    private suspend fun <T> resolveWithTransform(
        host: String,
        startQuery: (
            host: String,
            onAddresses: (List<InetAddress>) -> Unit,
            onError: () -> Unit,
        ) -> () -> Unit,
        transform: (List<InetAddress>?) -> T,
    ): T? = suspendCancellableCoroutine { cont ->
        val settled = AtomicBoolean(false)
        val cancel = startQuery(
            host,
            { addresses ->
                if (settled.compareAndSet(false, true) && cont.isActive) {
                    cont.resume(transform(addresses))
                }
            },
            {
                if (settled.compareAndSet(false, true) && cont.isActive) {
                    cont.resume(null)
                }
            },
        )
        cont.invokeOnCancellation {
            settled.set(true)
            runCatching { cancel() }
        }
    }

    /** Picks an IPv4 address first when [ipv4Only] is set, falling back to IPv6/NAT64. */
    fun pickResolvedAddress(addresses: List<InetAddress>?, ipv4Only: Boolean): String? {
        if (addresses.isNullOrEmpty()) return null
        val preferred = if (ipv4Only) addresses.firstOrNull { it is Inet4Address } else null
        return (preferred ?: addresses.first()).hostAddress
    }

    /**
     * Returns every usable candidate, deduplicated and capped at 16 (the
     * native Happy Eyeballs cap). With [ipv4Only], IPv4 answers win when
     * any exist; otherwise IPv6/NAT64 answers remain usable.
     */
    fun pickResolvedAddresses(addresses: List<InetAddress>?, ipv4Only: Boolean): List<String> {
        if (addresses.isNullOrEmpty()) return emptyList()
        val v4 = if (ipv4Only) addresses.filter { it is Inet4Address } else emptyList()
        val usable = v4.ifEmpty { addresses }
        return usable.mapNotNull { it.hostAddress }.distinct().take(16)
    }
}
