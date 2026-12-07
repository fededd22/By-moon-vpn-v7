package com.moon.vpn.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.moon.vpn.ConnectionStatus
import com.moon.vpn.LogLevel
import com.moon.vpn.PingState
import com.moon.vpn.R
import com.moon.vpn.VpnLogEntry
import com.moon.vpn.VpnLogManager
import com.moon.vpn.ui.theme.AmberNotice
import com.moon.vpn.ui.theme.AmberNoticeContainer
import com.moon.vpn.ui.theme.ConnectedGreen
import com.moon.vpn.ui.theme.ConnectedGreenContainer
import com.moon.vpn.ui.theme.ErrorCoral
import com.moon.vpn.ui.theme.ErrorCoralContainer
import com.moon.vpn.ui.theme.MutedNoteText

private enum class LogFilter {
    ALL,
    CONNECTION,
    ERRORS
}

@Composable
fun LogsTab(
    logs: List<VpnLogEntry>,
    status: ConnectionStatus,
    activePingState: PingState,
    onPingActive: () -> Unit,
    onClearLogs: () -> Unit
) {
    val context = LocalContext.current
    var filter by remember { mutableStateOf(LogFilter.ALL) }
    val listState = rememberLazyListState()

    val filteredLogs = remember(logs, filter) {
        when (filter) {
            LogFilter.ALL -> logs
            LogFilter.CONNECTION -> logs.filter {
                it.tag in setOf("VPN", "PROBE", "TUN", "DNS", "ENGINE")
            }
            LogFilter.ERRORS -> logs.filter {
                it.level == LogLevel.ERROR || it.level == LogLevel.WARN
            }
        }
    }

    LaunchedEffect(filteredLogs.size) {
        if (filteredLogs.isNotEmpty()) {
            listState.animateScrollToItem(filteredLogs.lastIndex)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp, vertical = 16.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.logs_header_title),
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onBackground
                )
                Spacer(modifier = Modifier.height(4.dp))
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    val statusLabel = when (status) {
                        ConnectionStatus.Disconnected -> stringResource(R.string.status_disconnected)
                        ConnectionStatus.Connecting -> stringResource(R.string.action_connecting)
                        is ConnectionStatus.Connected -> stringResource(R.string.status_connected)
                        is ConnectionStatus.Error -> stringResource(R.string.status_connection_failed)
                        ConnectionStatus.PermissionDenied -> stringResource(R.string.status_permission_denied)
                    }
                    val statusColor = when (status) {
                        is ConnectionStatus.Connected -> ConnectedGreen
                        is ConnectionStatus.Error -> ErrorCoral
                        ConnectionStatus.Connecting -> MaterialTheme.colorScheme.primary
                        else -> MutedNoteText
                    }
                    Text(
                        text = statusLabel,
                        style = MaterialTheme.typography.labelSmall,
                        color = statusColor
                    )
                    PingStatusBadge(
                        pingState = activePingState,
                        onClick = onPingActive
                    )
                }
            }

            Row {
                IconButton(
                    onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        cm?.setPrimaryClip(ClipData.newPlainText("ByMoonVpnLogs", VpnLogManager.formatAllAsText()))
                        Toast.makeText(context, context.getString(R.string.logs_copied), Toast.LENGTH_SHORT).show()
                    },
                    enabled = logs.isNotEmpty(),
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("copy_logs_button")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ContentCopy,
                        contentDescription = stringResource(R.string.logs_copy),
                        tint = MaterialTheme.colorScheme.primary
                    )
                }

                IconButton(
                    onClick = onClearLogs,
                    enabled = logs.isNotEmpty(),
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("clear_logs_button")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.DeleteSweep,
                        contentDescription = stringResource(R.string.logs_clear),
                        tint = ErrorCoral
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            FilterChip(
                selected = filter == LogFilter.ALL,
                onClick = { filter = LogFilter.ALL },
                label = { Text(stringResource(R.string.logs_filter_all), style = MaterialTheme.typography.labelSmall) }
            )
            FilterChip(
                selected = filter == LogFilter.CONNECTION,
                onClick = { filter = LogFilter.CONNECTION },
                label = { Text(stringResource(R.string.logs_filter_connection), style = MaterialTheme.typography.labelSmall) }
            )
            FilterChip(
                selected = filter == LogFilter.ERRORS,
                onClick = { filter = LogFilter.ERRORS },
                label = { Text(stringResource(R.string.logs_filter_errors), style = MaterialTheme.typography.labelSmall) }
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        Surface(
            modifier = Modifier.fillMaxSize(),
            shape = MaterialTheme.shapes.medium,
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
        ) {
            if (filteredLogs.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(24.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(
                            imageVector = Icons.Rounded.Terminal,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(40.dp)
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        Text(
                            text = stringResource(R.string.logs_empty_title),
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = stringResource(R.string.logs_empty_subtitle),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MutedNoteText,
                            textAlign = TextAlign.Center
                        )
                    }
                }
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier
                        .fillMaxSize()
                        .testTag("logs_list"),
                    contentPadding = PaddingValues(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(filteredLogs, key = { it.id }) { entry ->
                        LogEntryRow(entry = entry)
                    }
                }
            }
        }
    }
}

@Composable
private fun LogEntryRow(entry: VpnLogEntry) {
    val (bg, fg, tagLabel) = when (entry.level) {
        LogLevel.INFO -> Triple(
            MaterialTheme.colorScheme.surfaceVariant,
            MaterialTheme.colorScheme.primary,
            "INFO"
        )
        LogLevel.SUCCESS -> Triple(
            ConnectedGreenContainer,
            ConnectedGreen,
            "OK"
        )
        LogLevel.WARN -> Triple(
            AmberNoticeContainer,
            AmberNotice,
            "WARN"
        )
        LogLevel.ERROR -> Triple(
            ErrorCoralContainer,
            ErrorCoral,
            "ERR"
        )
    }

    Column(
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Surface(
                    shape = MaterialTheme.shapes.small,
                    color = bg
                ) {
                    Text(
                        text = "$tagLabel • ${entry.tag}",
                        style = MaterialTheme.typography.labelSmall.copy(
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            textDirection = TextDirection.Ltr
                        ),
                        color = fg,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                    )
                }
            }
            Text(
                text = entry.formattedTime,
                style = MaterialTheme.typography.labelSmall.copy(
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    textDirection = TextDirection.Ltr
                ),
                color = MutedNoteText
            )
        }
        Spacer(modifier = Modifier.height(3.dp))
        Text(
            text = entry.message,
            style = MaterialTheme.typography.labelSmall.copy(
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                lineHeight = 16.sp,
                textDirection = TextDirection.Ltr
            ),
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.fillMaxWidth()
        )
    }
}
