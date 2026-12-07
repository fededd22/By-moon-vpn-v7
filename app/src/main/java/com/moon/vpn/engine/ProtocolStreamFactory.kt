package com.moon.vpn.engine

import android.net.VpnService
import com.moon.vpn.TunnelProfile
import com.moon.vpn.TunnelProtocol
import java.net.InetAddress

object ProtocolStreamFactory {

    fun openTcpStream(
        vpnService: VpnService?,
        resolvedAddress: InetAddress,
        profile: TunnelProfile,
        effectiveSni: String,
        effectiveWsHost: String,
        passwordHashHex: ByteArray,
        dstAddress: ByteArray,
        dstPort: Int,
        connectTimeoutMs: Int = 8_000,
        readTimeoutMs: Int = 90_000
    ): TunnelStreamClient {
        val v2 = profile.v2rayConfig
        val useTls = !v2.security.equals("none", ignoreCase = true)
        val useWs = !v2.transportNetwork.equals("TCP", ignoreCase = true)

        val transport = TrojanWebSocketClient.connect(
            vpnService = vpnService,
            resolvedAddress = resolvedAddress,
            port = v2.port,
            sniHost = effectiveSni,
            wsPath = v2.wsPath,
            wsHostHeader = effectiveWsHost,
            connectTimeoutMs = connectTimeoutMs,
            readTimeoutMs = readTimeoutMs,
            useTls = useTls,
            useWebSocket = useWs
        )

        return try {
            when (profile.protocol) {
                TunnelProtocol.TROJAN -> {
                    val header = TrojanProtocol.buildRequestHeader(
                        passwordHashHex = passwordHashHex,
                        command = TrojanProtocol.CMD_CONNECT,
                        dstAddress = dstAddress,
                        dstPort = dstPort
                    )
                    transport.sendBinary(header)
                    transport
                }
                TunnelProtocol.VLESS -> {
                    val uuidBytes = VlessProtocol.uuidToBytes(v2.uuid)
                    VlessStreamClient(
                        delegate = transport,
                        uuidBytes = uuidBytes,
                        command = VlessProtocol.CMD_TCP,
                        dstAddress = dstAddress,
                        dstPort = dstPort
                    ).also { it.ensureHeaderSent() }
                }
                TunnelProtocol.VMESS -> {
                    VmessStreamClient(
                        delegate = transport,
                        uuidStr = v2.uuid,
                        command = VmessProtocol.CMD_TCP,
                        dstAddress = dstAddress,
                        dstPort = dstPort
                    ).also { it.ensureHeaderSent() }
                }
            }
        } catch (t: Throwable) {
            transport.close()
            throw t
        }
    }
}
