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
    ): String? = resolveWith(host, ipv4Only) { targetHost, onAddresses, onError ->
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
    ): String? = suspendCancellableCoroutine { cont ->
        val settled = AtomicBoolean(false)
        val cancel = startQuery(
            host,
            { addresses ->
                if (settled.compareAndSet(false, true) && cont.isActive) {
                    cont.resume(pickResolvedAddress(addresses, ipv4Only))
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
}
