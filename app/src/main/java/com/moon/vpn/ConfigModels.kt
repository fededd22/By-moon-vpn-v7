package com.moon.vpn

import java.util.UUID

enum class TunnelProtocol(val label: String) {
    TROJAN("TROJAN"),
    VLESS("VLESS"),
    VMESS("VMESS");

    companion object {
        fun fromString(raw: String?): TunnelProtocol {
            return when (raw?.trim()?.uppercase()) {
                "VLESS" -> VLESS
                "VMESS" -> VMESS
                else -> TROJAN
            }
        }
    }
}

data class V2rayConfig(
    val host: String,
    val port: Int,
    val uuid: String,
    val transportNetwork: String,
    val serverNameIndication: String,
    val wsPath: String,
    val wsHeaderHost: String,
    val security: String = "tls",
    val encryption: String = "none",
    val alterId: Int = 0,
    val proxyEnabled: Boolean = false,
    val proxyHost: String = "",
    val payload: String = "",
    val injectSni: String = ""
)

data class TunnelProfile(
    val id: String = UUID.randomUUID().toString(),
    val displayName: String,
    val rawClientName: String,
    val tunnelType: String,
    val v2rayConfig: V2rayConfig,
    val isCustomOverride: Boolean = false,
    val isBuiltIn: Boolean = false,
    val isLocked: Boolean = false
) {
    val protocol: TunnelProtocol
        get() = TunnelProtocol.fromString(tunnelType)
}

sealed interface PingState {
    data object Idle : PingState
    data object Testing : PingState
    data class Reachable(val latencyMs: Long) : PingState
    data class Unreachable(val reason: String) : PingState
}

sealed interface MoonImportResult {
    data class Success(val profiles: List<TunnelProfile>) : MoonImportResult
    data class PasswordRequired(val rawPayload: String) : MoonImportResult
    data class WrongPassword(val rawPayload: String) : MoonImportResult
    data object InvalidFormat : MoonImportResult
}
