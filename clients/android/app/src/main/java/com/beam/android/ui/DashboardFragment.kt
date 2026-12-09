package com.beam.android.ui

import android.content.res.ColorStateList
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.util.Log
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.core.graphics.ColorUtils
import androidx.core.view.isVisible
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.beam.android.R
import com.beam.android.databinding.FragmentDashboardBinding
import com.beam.android.storage.EncryptedProfileStore
import com.beam.android.vpn.TelemetryDto
import com.beam.android.vpn.VpnState
import com.beam.android.vpn.VpnStateLabels
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Status, active profile and connect button.
 *
 * Battery rule: telemetry is polled at [POLL_INTERVAL_MS] only while the view
 * is STARTED and only while connected or degraded. Zero polling elsewhere.
 */
class DashboardFragment : Fragment() {

    private var _binding: FragmentDashboardBinding? = null
    private val binding get() = _binding!!
    private val tabVisible = MutableStateFlow(true)
    private var lastTelemetryJson: String? = null
    private var lastRenderedTelemetry: TelemetryDto? = null
    private var hasRenderedTelemetry: Boolean = false
    /** True while the shown counters are frozen because binder polling failed. */
    private var telemetryStale: Boolean = false
    /** Last state seen via [renderStatus]; drives the degraded hint between polls. */
    private var lastStatusState: Int = VpnState.DISCONNECTED
    private var profileLoadJob: Job? = null
    private var connectLookupJob: Job? = null
    private var connectPending = false

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?,
    ): View {
        _binding = FragmentDashboardBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        binding.connectButton.setOnClickListener { toggleVpn() }
        binding.addProfileButton.setOnClickListener {
            (requireActivity() as MainActivity).openProfiles()
        }
        observeStatus()
    }

    override fun onResume() {
        super.onResume()
        // Recovery hatch: a connect that never produced a state change must not leave
        // the button stuck on "Connecting…".
        if (connectPending) {
            connectPending = false
            connectLookupJob?.cancel()
            renderStatus((requireActivity() as MainActivity).status.value)
        }
        if (!isHidden) renderActiveProfile()
    }

    override fun onHiddenChanged(hidden: Boolean) {
        super.onHiddenChanged(hidden)
        tabVisible.value = !hidden
        if (!hidden && _binding != null) {
            if (connectPending) {
                connectPending = false
                connectLookupJob?.cancel()
                renderStatus((requireActivity() as MainActivity).status.value)
            }
            renderActiveProfile()
        }
    }

    override fun onDestroyView() {
        lastTelemetryJson = null
        lastRenderedTelemetry = null
        hasRenderedTelemetry = false
        telemetryStale = false
        lastStatusState = VpnState.DISCONNECTED
        profileLoadJob?.cancel()
        profileLoadJob = null
        connectLookupJob?.cancel()
        connectLookupJob = null
        connectPending = false
        _binding = null
        super.onDestroyView()
    }

    private fun observeStatus() {
        val main = requireActivity() as MainActivity
        tabVisible.value = !isHidden
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    main.status.collectLatest { status ->
                        // A local banner clear (DISCONNECTED + null detail) is not service truth;
                        // keep connectPending active so a Retry tap does not flicker or double-dial.
                        if (status.state != VpnState.DISCONNECTED || status.detail != null) {
                            connectPending = false
                            connectLookupJob?.cancel()
                        }
                        renderStatus(status)
                    }
                }
                launch {
                    combine(
                        main.status.map { it.state }.distinctUntilChanged(),
                        tabVisible,
                    ) { state, visible -> state to visible }
                        .distinctUntilChanged()
                        .collectLatest { (state, visible) ->
                            if (state == VpnState.CONNECTED || state == VpnState.DEGRADED) {
                                if (!visible) return@collectLatest
                                while (true) {
                                    refreshTelemetry()
                                    delay(POLL_INTERVAL_MS)
                                }
                            } else {
                                renderTelemetry(null)
                            }
                        }
                }
            }
        }
    }

    private fun toggleVpn() {
        val main = requireActivity() as MainActivity
        val state = main.status.value.state
        if (state == VpnState.CONNECTED || state == VpnState.DEGRADED ||
            state == VpnState.CONNECTING
        ) {
            main.requestDisconnect()
            return
        }
        // A teardown in progress or a tap already being served must not start a dial.
        if (state == VpnState.DISCONNECTING || connectPending || connectLookupJob?.isActive == true) {
            return
        }
        connectPending = true
        renderStatus(main.status.value)
        val context = requireContext()
        connectLookupJob = viewLifecycleOwner.lifecycleScope.launch {
            val lookup = withContext(Dispatchers.IO) {
                try {
                    Result.success(EncryptedProfileStore(context).getActiveProfile())
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Result.failure(e)
                }
            }
            // An unreadable store is not "no profile": never navigate away or
            // dial on a failed read, only surface the retryable error.
            if (lookup.isFailure) {
                val error = lookup.exceptionOrNull()!!
                Log.w(TAG, "active profile load failed (${error::class.simpleName})")
                connectPending = false
                renderStatus(main.status.value)
                toast(R.string.profiles_load_failed)
                return@launch
            }
            val profile = lookup.getOrNull()
            if (profile == null) {
                connectPending = false
                renderStatus(main.status.value)
                main.openProfiles()
            } else {
                main.requestConnect(profile.id)
                // Watchdog: if the service never emits a new state, restore the button
                // automatically without waiting for a tab switch or resume.
                delay(CONNECT_PENDING_TIMEOUT_MS)
                if (connectPending) {
                    connectPending = false
                    renderStatus(main.status.value)
                }
            }
        }
    }

    private suspend fun refreshTelemetry() {
        val main = requireActivity() as MainActivity
        val service = main.beam ?: run {
            renderTelemetryStale()
            return
        }
        val previousJson = lastTelemetryJson
        val skipIfUnchanged = hasRenderedTelemetry && !telemetryStale
        var fetchFailed = false
        val result = withContext(Dispatchers.IO) {
            val rawJson = runCatching { service.getTelemetryJson() }.getOrNull()
            if (rawJson == null) {
                fetchFailed = true
                return@withContext null
            }
            if (skipIfUnchanged && rawJson == previousJson) return@withContext null
            rawJson to TelemetryDto.fromJson(rawJson)
        }
        if (fetchFailed) {
            // Binder polling returned null (or threw): keep the last numbers
            // on screen but say they are stale instead of freezing silently.
            renderTelemetryStale()
            return
        }
        // Null without failure is the unchanged-payload dedupe hit: no-op.
        val fresh = result ?: return
        lastTelemetryJson = fresh.first
        renderTelemetry(fresh.second)
    }

    /** Keeps the frozen counters visible and flags them as stale. */
    private fun renderTelemetryStale() {
        telemetryStale = true
        refreshTelemetryHint()
    }

    private fun degradedHintText(): String? {
        val degraded = lastStatusState == VpnState.DEGRADED ||
            lastRenderedTelemetry?.state == VpnState.DEGRADED
        if (!degraded) return null
        val streak = lastRenderedTelemetry?.consecutiveDialFailures ?: 0L
        return if (streak > 0L) {
            getString(R.string.telemetry_degraded_streak, streak)
        } else {
            getString(R.string.telemetry_degraded_hint)
        }
    }

    /**
     * Single hint line under the counters, by priority: stale values first
     * (the streak would be stale data too), then the degraded streak, then
     * the idle note while disconnected.
     */
    private fun refreshTelemetryHint() {
        val binding = _binding ?: return
        when {
            telemetryStale -> {
                binding.telemetryHint.isVisible = true
                setTextIfChanged(binding.telemetryHint, getString(R.string.telemetry_stale_hint))
            }
            else -> {
                val degraded = degradedHintText()
                if (degraded != null) {
                    binding.telemetryHint.isVisible = true
                    setTextIfChanged(binding.telemetryHint, degraded)
                } else if (lastRenderedTelemetry == null) {
                    binding.telemetryHint.isVisible = true
                    setTextIfChanged(binding.telemetryHint, getString(R.string.telemetry_idle_hint))
                } else {
                    binding.telemetryHint.isVisible = false
                }
            }
        }
    }

    private fun renderTelemetry(telemetry: TelemetryDto?) {
        val binding = _binding ?: return
        val wasStale = telemetryStale
        telemetryStale = false
        if (telemetry == null) lastTelemetryJson = null
        if (hasRenderedTelemetry && telemetry == lastRenderedTelemetry && !wasStale) return
        hasRenderedTelemetry = true
        lastRenderedTelemetry = telemetry
        val dash = getString(R.string.telemetry_none)
        setTextIfChanged(
            binding.rttValue,
            telemetry?.lastRttMs?.let { String.format(Locale.US, "%d ms", it) } ?: dash,
        )
        // Keep the flows/TX/RX rows mounted for the whole connected session:
        // hiding them at zero made the card jump between polls.
        binding.flowsColumn.isVisible = telemetry != null
        if (telemetry != null) {
            setTextIfChanged(
                binding.flowsValue,
                "${telemetry.activeTcpFlows} / ${telemetry.activeUdpSessions}",
            )
        }
        binding.txRxRow.isVisible = telemetry != null
        if (telemetry != null) {
            setTextIfChanged(binding.txValue, telemetry.bytesTx?.let(::formatBytes) ?: dash)
            setTextIfChanged(binding.rxValue, telemetry.bytesRx?.let(::formatBytes) ?: dash)
        }
        setTextIfChanged(binding.dialFailuresValue, telemetry?.dialFailures?.toString() ?: dash)
        setTextIfChanged(binding.dropsValue, telemetry?.drops?.toString() ?: dash)
        refreshTelemetryHint()
    }

    private fun setTextIfChanged(view: TextView, value: CharSequence) {
        if (view.text?.toString() != value.toString()) {
            view.text = value
        }
    }

    private fun renderStatus(status: BeamStatus) {
        val binding = _binding ?: return
        lastStatusState = status.state
        val accent = ContextCompat.getColor(requireContext(), statusColor(status.state))
        setTextIfChanged(binding.statusBadge, getString(VpnStateLabels.statusLabel(status.state)))
        binding.statusBadge.setTextColor(accent)
        binding.statusBadge.backgroundTintList =
            ColorStateList.valueOf(ColorUtils.setAlphaComponent(accent, BADGE_ALPHA))

        val detail = status.detail?.takeIf { it.isNotBlank() }
        binding.statusDetail.isVisible = detail != null
        if (detail != null) {
            setTextIfChanged(binding.statusDetail, detail)
            binding.statusDetail.setTextColor(accent)
            binding.statusDetail.backgroundTintList =
                ColorStateList.valueOf(ColorUtils.setAlphaComponent(accent, BANNER_ALPHA))
        }

        // A DEGRADED transition must surface its streak hint immediately,
        // not wait for the next telemetry poll.
        refreshTelemetryHint()

        if (connectPending) {
            // A tap is being served: instant feedback, and renderStatus re-enables later.
            binding.connectButton.isEnabled = false
            binding.connectButton.text = getString(R.string.action_connecting)
            return
        }
        val connected = status.state == VpnState.CONNECTED || status.state == VpnState.DEGRADED
        // Stays enabled while CONNECTING as "Cancel" so a hanging dial can abort.
        binding.connectButton.isEnabled = connected || status.state == VpnState.DISCONNECTED ||
            status.state == VpnState.CONNECTING
        binding.connectButton.text = getString(
            when (status.state) {
                VpnState.CONNECTED, VpnState.DEGRADED -> R.string.action_disconnect
                VpnState.CONNECTING -> R.string.action_cancel
                VpnState.DISCONNECTING -> R.string.action_disconnecting
                else -> if (detail != null) R.string.action_retry else R.string.action_connect
            },
        )
    }

    private fun renderActiveProfile() {
        val context = requireContext()
        profileLoadJob?.cancel()
        profileLoadJob = viewLifecycleOwner.lifecycleScope.launch {
            val lookup = withContext(Dispatchers.IO) {
                try {
                    Result.success(EncryptedProfileStore(context).getActiveProfile())
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Result.failure(e)
                }
            }
            val binding = _binding ?: return@launch
            if (lookup.isFailure) {
                // Unreadable/corrupt store: error + retry, never "no profile".
                val error = lookup.exceptionOrNull()!!
                Log.w(TAG, "active profile load failed (${error::class.simpleName})")
                binding.activeProfileName.text = getString(R.string.profiles_load_failed)
                binding.activeProfileServer.isVisible = false
                binding.addProfileButton.text = getString(R.string.action_retry)
                binding.addProfileButton.isVisible = true
                binding.addProfileButton.setOnClickListener { renderActiveProfile() }
                return@launch
            }
            val profile = lookup.getOrNull()
            binding.activeProfileName.text =
                profile?.name ?: getString(R.string.dashboard_no_profile)
            binding.activeProfileServer.isVisible = profile != null
            if (profile != null) {
                binding.activeProfileServer.text = getString(
                    R.string.profiles_server_format, profile.serverHost, profile.serverPort,
                )
            }
            if (profile == null) {
                binding.addProfileButton.text = getString(R.string.dashboard_add_profile)
                binding.addProfileButton.setOnClickListener {
                    (requireActivity() as MainActivity).openProfiles()
                }
            }
            binding.addProfileButton.isVisible = profile == null
        }
    }

    private fun toast(resId: Int) {
        context?.let { Toast.makeText(it, resId, Toast.LENGTH_SHORT).show() }
    }

    private fun statusColor(state: Int): Int = when (state) {
        VpnState.CONNECTING, VpnState.DISCONNECTING -> R.color.status_connecting
        VpnState.CONNECTED -> R.color.status_connected
        VpnState.DEGRADED -> R.color.status_degraded
        else -> R.color.status_disconnected
    }

    private fun formatBytes(bytes: Long?): String {
        if (bytes == null) return getString(R.string.telemetry_none)
        if (bytes < 1024L) return "${bytes} B"
        val kib = bytes / 1024.0
        if (kib < 1024.0) return String.format(Locale.US, "%.1f KiB", kib)
        val mib = kib / 1024.0
        if (mib < 1024.0) return String.format(Locale.US, "%.1f MiB", mib)
        return String.format(Locale.US, "%.1f GiB", mib / 1024.0)
    }

    private companion object {
        const val TAG = "DashboardFragment"
        // Steady-state poll only: the Rust side caches unchanged renders, and state
        // changes still arrive instantly through the state callback path.
        const val POLL_INTERVAL_MS = 4_000L
        const val CONNECT_PENDING_TIMEOUT_MS = 8_000L
        const val BADGE_ALPHA = 0x26
        const val BANNER_ALPHA = 0x1A
    }
}
