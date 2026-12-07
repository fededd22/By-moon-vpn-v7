package com.moon.vpn.engine

import android.net.VpnService
import android.os.SystemClock
import com.moon.vpn.PingState
import com.moon.vpn.TunnelProfile
import com.moon.vpn.VpnLogManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.Inet4Address
import java.net.InetAddress

object ServerPingTester {

    suspend fun measurePing(
        profile: TunnelProfile,
        vpnService: VpnService? = null,
        logResult: Boolean = true
    ): PingState = withContext(Dispatchers.IO) {
        val v2 = profile.v2rayConfig
        val host = v2.host.trim().ifEmpty { v2.wsHeaderHost.trim() }
        if (host.isEmpty()) {
            return@withContext PingState.Unreachable("Missing host")
        }

        val useTls = !v2.security.equals("none", ignoreCase = true)
        val useWs = !v2.transportNetwork.equals("TCP", ignoreCase = true)

        val candidates = TrojanEndpointResolver.buildCandidates(profile)
        var lastError: Throwable? = null

        for ((candidateHost, sni, wsHost) in candidates) {
            if (candidateHost.isEmpty()) continue
            try {
                val addresses = InetAddress.getAllByName(candidateHost)
                    .sortedBy { if (it is Inet4Address) 0 else 1 }
                for (resolved in addresses) {
                    var client: TrojanWebSocketClient? = null
                    try {
                        val startNs = SystemClock.elapsedRealtimeNanos()
                        client = TrojanWebSocketClient.connect(
                            vpnService = vpnService,
                            resolvedAddress = resolved,
                            port = v2.port,
                            sniHost = sni,
                            wsPath = v2.wsPath,
                            wsHostHeader = wsHost,
                            connectTimeoutMs = 5_000,
                            readTimeoutMs = 5_000,
                            useTls = useTls,
                            useWebSocket = useWs
                        )
                        val elapsedMs = ((SystemClock.elapsedRealtimeNanos() - startNs) / 1_000_000L)
                            .coerceAtLeast(1L)
                        client.close()
                        if (logResult) {
                            val targetLabel = if (profile.isLocked) {
                                "Locked Server"
                            } else {
                                "${resolved.hostAddress}:${v2.port}"
                            }
                            VpnLogManager.success(
                                "PING",
                                "${profile.displayName} (${profile.protocol.label}) -> $targetLabel = ${elapsedMs} ms"
                            )
                        }
                        return@withContext PingState.Reachable(elapsedMs)
                    } catch (t: Throwable) {
                        client?.close()
                        lastError = t
                    }
                }
            } catch (t: Throwable) {
                lastError = t
            }
        }

        val reason = lastError?.localizedMessage?.takeIf { it.isNotBlank() }
            ?: lastError?.javaClass?.simpleName
            ?: "Timeout"
        if (logResult) {
            VpnLogManager.warn("PING", "${profile.displayName} failed: $reason")
        }
        PingState.Unreachable(reason)
    }
}
