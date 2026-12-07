package com.moon.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong

enum class LogLevel {
    INFO,
    SUCCESS,
    WARN,
    ERROR
}

data class VpnLogEntry(
    val id: Long,
    val timestampMs: Long,
    val formattedTime: String,
    val level: LogLevel,
    val tag: String,
    val message: String
)

object VpnLogManager {
    private const val MAX_ENTRIES = 400
    private val idCounter = AtomicLong(1L)
    private val timeFormat = ThreadLocal.withInitial {
        SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    }

    private val _logs = MutableStateFlow<List<VpnLogEntry>>(emptyList())
    val logs: StateFlow<List<VpnLogEntry>> = _logs.asStateFlow()

    fun info(tag: String, message: String) = append(LogLevel.INFO, tag, message)

    fun success(tag: String, message: String) = append(LogLevel.SUCCESS, tag, message)

    fun warn(tag: String, message: String) = append(LogLevel.WARN, tag, message)

    fun error(tag: String, message: String) = append(LogLevel.ERROR, tag, message)

    fun append(level: LogLevel, tag: String, message: String) {
        val now = System.currentTimeMillis()
        val timeText = timeFormat.get()?.format(Date(now)) ?: ""
        val entry = VpnLogEntry(
            id = idCounter.getAndIncrement(),
            timestampMs = now,
            formattedTime = timeText,
            level = level,
            tag = tag,
            message = message
        )
        _logs.update { current ->
            val updated = if (current.size >= MAX_ENTRIES) {
                current.drop(current.size - MAX_ENTRIES + 1) + entry
            } else {
                current + entry
            }
            updated
        }
    }

    fun clear() {
        _logs.value = emptyList()
    }

    fun formatAllAsText(): String {
        return _logs.value.joinToString("\n") { entry ->
            "[${entry.formattedTime}] [${entry.level.name}] [${entry.tag}] ${entry.message}"
        }
    }
}
