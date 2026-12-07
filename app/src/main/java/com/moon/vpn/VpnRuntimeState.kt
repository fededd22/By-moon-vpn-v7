package com.moon.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

sealed interface ConnectionStatus {
    data object Disconnected : ConnectionStatus
    data object Connecting : ConnectionStatus
    data class Connected(
        val connectedAtMillis: Long,
        val txBytes: Long = 0L,
        val rxBytes: Long = 0L
    ) : ConnectionStatus
    data class Error(val reason: String) : ConnectionStatus
    data object PermissionDenied : ConnectionStatus
}

object VpnRuntimeState {
    private val _status = MutableStateFlow<ConnectionStatus>(ConnectionStatus.Disconnected)
    val status: StateFlow<ConnectionStatus> = _status.asStateFlow()

    fun setConnecting() {
        _status.value = ConnectionStatus.Connecting
    }

    fun setConnected(connectedAtMillis: Long) {
        _status.value = ConnectionStatus.Connected(connectedAtMillis = connectedAtMillis)
    }

    fun updateTraffic(txBytes: Long, rxBytes: Long) {
        _status.update { current ->
            if (current is ConnectionStatus.Connected) {
                current.copy(txBytes = txBytes, rxBytes = rxBytes)
            } else {
                current
            }
        }
    }

    fun setError(reason: String) {
        _status.value = ConnectionStatus.Error(reason)
    }

    fun setPermissionDenied() {
        _status.value = ConnectionStatus.PermissionDenied
    }

    fun setDisconnected() {
        _status.value = ConnectionStatus.Disconnected
    }
}
