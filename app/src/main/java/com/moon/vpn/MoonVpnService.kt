package com.moon.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.moon.vpn.engine.TrojanEndpointResolver
import com.moon.vpn.engine.TunPacketEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class MoonVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var connectJob: Job? = null
    private var tunFd: ParcelFileDescriptor? = null
    private var packetEngine: TunPacketEngine? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopTunnel(preserveError = false)
                stopForegroundCompat()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_CONNECT, null -> {
                promoteToForeground()
                startTunnel()
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun promoteToForeground() {
        ensureNotificationChannel()
        val openAppIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_moon_status)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.notification_connected_text))
            .setContentIntent(openAppIntent)
            .setOngoing(true)
            .setSilent(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java) ?: return
            if (manager.getNotificationChannel(CHANNEL_ID) == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.notification_channel_name),
                    NotificationManager.IMPORTANCE_LOW
                )
                manager.createNotificationChannel(channel)
            }
        }
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun startTunnel() {
        if (connectJob?.isActive == true || packetEngine != null) return

        VpnRuntimeState.setConnecting()
        connectJob = serviceScope.launch {
            try {
                val profile = ConfigManager.loadProfile(applicationContext)
                    ?: throw IllegalStateException(getString(R.string.home_no_profile_title))
                val endpointLabel = if (profile.isLocked) {
                    "Locked Server"
                } else {
                    "${profile.v2rayConfig.host}:${profile.v2rayConfig.port}"
                }
                VpnLogManager.info(
                    "VPN",
                    "Connecting to ${profile.displayName} [${profile.protocol.label} • ${profile.v2rayConfig.transportNetwork} • $endpointLabel]"
                )
                val activeEndpoint = TrojanEndpointResolver.probeFirstWorking(profile, vpnService = null)

                val builder = Builder()
                    .setSession(profile.displayName)
                    .setMtu(1400)
                    .addAddress("10.0.0.2", 32)
                    .addRoute("0.0.0.0", 0)
                    .addAddress("fd00:1::2", 128)
                    .addRoute("::", 0)
                    .addDnsServer("8.8.8.8")
                    .addDnsServer("1.1.1.1")

                runCatching { builder.addDisallowedApplication(packageName) }

                val establishedFd = builder.establish()
                    ?: throw IllegalStateException(getString(R.string.error_tun_establish_failed))

                tunFd = establishedFd
                VpnLogManager.info("TUN", "TUN interface established (10.0.0.2 / MTU 1400)")

                val engine = TunPacketEngine(
                    vpnService = this@MoonVpnService,
                    tunFd = establishedFd,
                    profile = profile,
                    initialEndpoint = activeEndpoint,
                    scope = serviceScope,
                    onTrafficUpdate = { tx, rx ->
                        VpnRuntimeState.updateTraffic(tx, rx)
                    },
                    onEngineStopped = { error ->
                        unregisterNetworkWatcher()
                        packetEngine = null
                        tunFd = null
                        if (error != null) {
                            val msg = error.localizedMessage ?: getString(R.string.error_connection_generic)
                            VpnLogManager.error("VPN", "Tunnel stopped with error: $msg")
                            VpnRuntimeState.setError(msg)
                        } else if (VpnRuntimeState.status.value is ConnectionStatus.Connected) {
                            VpnLogManager.info("VPN", "Tunnel disconnected")
                            VpnRuntimeState.setDisconnected()
                        }
                        stopForegroundCompat()
                        stopSelf()
                    }
                )
                packetEngine = engine
                engine.start()
                registerNetworkWatcher()
                VpnRuntimeState.setConnected(System.currentTimeMillis())
                val connectedEndpointLabel = if (profile.isLocked) {
                    "Locked Server"
                } else {
                    "${activeEndpoint.resolvedAddress.hostAddress}:${profile.v2rayConfig.port}"
                }
                VpnLogManager.success(
                    "VPN",
                    "Connected via ${profile.protocol.label} ($connectedEndpointLabel)"
                )
            } catch (t: Throwable) {
                stopTunnelInternal()
                val detail = t.localizedMessage?.takeIf { it.isNotBlank() }
                    ?: t::class.java.simpleName
                VpnLogManager.error("VPN", "Connection failed: $detail")
                VpnRuntimeState.setError(detail)
                stopForegroundCompat()
                stopSelf()
            } finally {
                connectJob = null
            }
        }
    }

    private fun registerNetworkWatcher() {
        unregisterNetworkWatcher()
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        var lastNetwork: Network? = null
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val previous = lastNetwork
                lastNetwork = network
                if (previous != null && previous != network) {
                    packetEngine?.refreshEndpointAsync(force = true)
                }
            }

            override fun onLost(network: Network) {
                if (lastNetwork == network) {
                    packetEngine?.refreshEndpointAsync(force = false)
                }
            }
        }
        runCatching {
            cm.registerNetworkCallback(request, callback)
            networkCallback = callback
        }
    }

    private fun unregisterNetworkWatcher() {
        val cb = networkCallback ?: return
        networkCallback = null
        runCatching {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        }
    }

    private fun stopTunnel(preserveError: Boolean) {
        connectJob?.cancel()
        connectJob = null
        stopTunnelInternal()
        val current = VpnRuntimeState.status.value
        if (!preserveError || (current !is ConnectionStatus.Error && current !is ConnectionStatus.PermissionDenied)) {
            if (current is ConnectionStatus.Connected || current is ConnectionStatus.Connecting) {
                VpnLogManager.info("VPN", "Disconnected by user")
            }
            VpnRuntimeState.setDisconnected()
        }
    }

    private fun stopTunnelInternal() {
        unregisterNetworkWatcher()
        packetEngine?.stop()
        packetEngine = null
        runCatching { tunFd?.close() }
        tunFd = null
    }

    override fun onRevoke() {
        VpnLogManager.warn("VPN", "VPN permission revoked by system")
        stopTunnel(preserveError = false)
        stopForegroundCompat()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel(preserveError = true)
        stopForegroundCompat()
        serviceScope.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_CONNECT = "com.moon.vpn.ACTION_CONNECT"
        const val ACTION_DISCONNECT = "com.moon.vpn.ACTION_DISCONNECT"
        private const val CHANNEL_ID = "moon_vpn_status"
        private const val NOTIFICATION_ID = 1001
    }
}
