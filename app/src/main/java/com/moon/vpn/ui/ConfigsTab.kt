package com.moon.vpn.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AddCircleOutline
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.IosShare
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.NetworkPing
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.moon.vpn.ConnectionStatus
import com.moon.vpn.PingState
import com.moon.vpn.R
import com.moon.vpn.TunnelProfile
import com.moon.vpn.TunnelProtocol
import com.moon.vpn.ui.theme.AmberNotice
import com.moon.vpn.ui.theme.AmberNoticeContainer
import com.moon.vpn.ui.theme.ConnectedGreen
import com.moon.vpn.ui.theme.ConnectedGreenContainer
import com.moon.vpn.ui.theme.DisconnectRed
import com.moon.vpn.ui.theme.ErrorCoral
import com.moon.vpn.ui.theme.ErrorCoralContainer
import com.moon.vpn.ui.theme.MutedNoteText

@Composable
fun ConfigsTab(
    profiles: List<TunnelProfile>,
    activeProfileId: String?,
    status: ConnectionStatus,
    pingStates: Map<String, PingState>,
    isPingingAll: Boolean,
    onSelectProfile: (String) -> Unit,
    onEditProfile: (TunnelProfile) -> Unit,
    onDeleteProfile: (String) -> Unit,
    onPingProfile: (TunnelProfile) -> Unit,
    onPingAll: () -> Unit,
    onOpenImport: () -> Unit,
    onExportProfile: (TunnelProfile) -> Unit,
    onExportAll: () -> Unit
) {
    val isTunnelLocked = status is ConnectionStatus.Connected || status is ConnectionStatus.Connecting
    var pendingDelete by remember { mutableStateOf<TunnelProfile?>(null) }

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
                    text = stringResource(R.string.configs_header_title),
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onBackground
                )
                Text(
                    text = stringResource(R.string.configs_count_format, profiles.size),
                    style = MaterialTheme.typography.labelSmall,
                    color = MutedNoteText
                )
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = onPingAll,
                    enabled = profiles.isNotEmpty() && !isPingingAll,
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("ping_all_button"),
                    shape = MaterialTheme.shapes.small,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
                ) {
                    if (isPingingAll) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(14.dp),
                            strokeWidth = 2.dp
                        )
                    } else {
                        Icon(
                            imageVector = Icons.Rounded.Speed,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = stringResource(R.string.ping_all_action),
                        style = MaterialTheme.typography.labelSmall
                    )
                }

                Button(
                    onClick = onOpenImport,
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("configs_import_button"),
                    shape = MaterialTheme.shapes.small,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.AddCircleOutline,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = stringResource(R.string.action_import),
                        style = MaterialTheme.typography.labelSmall
                    )
                }
            }
        }

        if (profiles.isNotEmpty()) {
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End
            ) {
                OutlinedButton(
                    onClick = onExportAll,
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("export_all_button"),
                    shape = MaterialTheme.shapes.small,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.IosShare,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = stringResource(R.string.export_all_action),
                        style = MaterialTheme.typography.labelSmall
                    )
                }
            }
        }

        if (isTunnelLocked) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = stringResource(R.string.configs_switch_disconnect_hint),
                style = MaterialTheme.typography.labelSmall,
                color = AmberNotice
            )
        }

        Spacer(modifier = Modifier.height(14.dp))

        if (profiles.isEmpty()) {
            EmptyConfigsState(
                onOpenImport = onOpenImport
            )
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .testTag("configs_list"),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                contentPadding = PaddingValues(bottom = 20.dp)
            ) {
                items(profiles, key = { it.id }) { item ->
                    val isSelected = item.id == activeProfileId
                    val pingState = pingStates[item.id] ?: PingState.Idle
                    val canModifyThis = !(isTunnelLocked && isSelected)
                    ConfigListCard(
                        profile = item,
                        isSelected = isSelected,
                        canSelect = !isTunnelLocked,
                        canModify = canModifyThis,
                        pingState = pingState,
                        onSelect = { onSelectProfile(item.id) },
                        onPing = { onPingProfile(item) },
                        onEdit = { onEditProfile(item) },
                        onExport = { onExportProfile(item) },
                        onDelete = { pendingDelete = item }
                    )
                }
            }
        }
    }

    pendingDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDelete = null },
            containerColor = MaterialTheme.colorScheme.surface,
            title = {
                Text(
                    text = stringResource(R.string.delete_confirm_title),
                    style = MaterialTheme.typography.titleMedium
                )
            },
            text = {
                Text(
                    text = stringResource(R.string.delete_confirm_body, target.displayName),
                    style = MaterialTheme.typography.bodyMedium
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        onDeleteProfile(target.id)
                        pendingDelete = null
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = DisconnectRed,
                        contentColor = MaterialTheme.colorScheme.onBackground
                    )
                ) {
                    Text(stringResource(R.string.action_delete_profile))
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDelete = null }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ConfigListCard(
    profile: TunnelProfile,
    isSelected: Boolean,
    canSelect: Boolean,
    canModify: Boolean,
    pingState: PingState,
    onSelect: () -> Unit,
    onPing: () -> Unit,
    onEdit: () -> Unit,
    onExport: () -> Unit,
    onDelete: () -> Unit
) {
    val borderColor = if (isSelected) {
        MaterialTheme.colorScheme.primary
    } else {
        MaterialTheme.colorScheme.outline
    }

    Surface(
        onClick = { if (canSelect) onSelect() },
        enabled = canSelect,
        shape = MaterialTheme.shapes.medium,
        color = if (isSelected) {
            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.72f)
        } else {
            MaterialTheme.colorScheme.surface
        },
        border = BorderStroke(if (isSelected) 1.5.dp else 1.dp, borderColor),
        tonalElevation = if (isSelected) 4.dp else 1.dp,
        modifier = Modifier
            .fillMaxWidth()
            .testTag("config_card_${profile.id}")
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (isSelected) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = stringResource(R.string.configs_active_badge),
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                    }
                    Text(
                        text = profile.displayName,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                PingStatusBadge(
                    pingState = pingState,
                    onClick = onPing
                )
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                ProtocolTypeBadge(protocol = profile.protocol)
                if (profile.isLocked) {
                    LockedBadge()
                }
                MetadataTag(text = profile.v2rayConfig.transportNetwork)
                MetadataTag(
                    text = if (profile.v2rayConfig.security.equals("none", ignoreCase = true)) {
                        "No TLS"
                    } else {
                        "TLS"
                    }
                )
                MetadataTag(
                    text = if (profile.isLocked) {
                        stringResource(R.string.locked_server_hidden)
                    } else {
                        "${profile.v2rayConfig.host}:${profile.v2rayConfig.port}"
                    }
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically
            ) {
                val canEdit = canModify && !profile.isLocked
                IconButton(
                    onClick = onPing,
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("ping_config_${profile.id}")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.NetworkPing,
                        contentDescription = stringResource(R.string.cd_ping_button),
                        tint = MaterialTheme.colorScheme.primary
                    )
                }

                IconButton(
                    onClick = onEdit,
                    enabled = canEdit,
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("edit_config_${profile.id}")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Edit,
                        contentDescription = stringResource(R.string.cd_edit_config),
                        tint = if (canEdit) MaterialTheme.colorScheme.onSurface else MutedNoteText
                    )
                }

                IconButton(
                    onClick = onExport,
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("export_config_${profile.id}")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.IosShare,
                        contentDescription = stringResource(R.string.cd_export_config),
                        tint = MaterialTheme.colorScheme.secondary
                    )
                }

                IconButton(
                    onClick = onDelete,
                    enabled = canModify,
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("delete_config_${profile.id}")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.DeleteOutline,
                        contentDescription = stringResource(R.string.cd_delete_config),
                        tint = if (canModify) ErrorCoral else MutedNoteText
                    )
                }
            }
        }
    }
}

@Composable
fun PingStatusBadge(
    pingState: PingState,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val (bg, fg, label) = when (pingState) {
        PingState.Idle -> Triple(
            MaterialTheme.colorScheme.surfaceVariant,
            MaterialTheme.colorScheme.onSurfaceVariant,
            stringResource(R.string.ping_untested)
        )
        PingState.Testing -> Triple(
            MaterialTheme.colorScheme.surfaceVariant,
            MaterialTheme.colorScheme.primary,
            stringResource(R.string.ping_testing)
        )
        is PingState.Reachable -> {
            val ms = pingState.latencyMs
            when {
                ms < 160L -> Triple(ConnectedGreenContainer, ConnectedGreen, stringResource(R.string.ping_ms_format, ms.toInt()))
                ms < 380L -> Triple(AmberNoticeContainer, AmberNotice, stringResource(R.string.ping_ms_format, ms.toInt()))
                else -> Triple(ErrorCoralContainer, ErrorCoral, stringResource(R.string.ping_ms_format, ms.toInt()))
            }
        }
        is PingState.Unreachable -> Triple(
            ErrorCoralContainer,
            ErrorCoral,
            stringResource(R.string.ping_timeout)
        )
    }

    Surface(
        onClick = onClick,
        shape = MaterialTheme.shapes.small,
        color = bg,
        border = BorderStroke(1.dp, fg.copy(alpha = 0.4f)),
        modifier = modifier
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (pingState is PingState.Testing) {
                CircularProgressIndicator(
                    modifier = Modifier.size(12.dp),
                    strokeWidth = 1.8.dp,
                    color = fg
                )
            } else {
                Icon(
                    imageVector = Icons.Rounded.Speed,
                    contentDescription = null,
                    tint = fg,
                    modifier = Modifier.size(13.dp)
                )
            }
            Spacer(modifier = Modifier.width(5.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall.copy(
                    textDirection = if (pingState is PingState.Reachable) TextDirection.Ltr else TextDirection.Rtl
                ),
                color = fg
            )
        }
    }
}

@Composable
private fun ProtocolTypeBadge(protocol: TunnelProtocol) {
    val (bg, fg) = when (protocol) {
        TunnelProtocol.TROJAN -> MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.primary
        TunnelProtocol.VLESS -> ConnectedGreenContainer to ConnectedGreen
        TunnelProtocol.VMESS -> AmberNoticeContainer to AmberNotice
    }
    Surface(
        shape = MaterialTheme.shapes.small,
        color = bg,
        border = BorderStroke(1.dp, fg.copy(alpha = 0.45f))
    ) {
        Text(
            text = protocol.label,
            style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
            color = fg,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
        )
    }
}

@Composable
private fun LockedBadge() {
    Surface(
        shape = MaterialTheme.shapes.small,
        color = AmberNoticeContainer,
        border = BorderStroke(1.dp, AmberNotice.copy(alpha = 0.5f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Lock,
                contentDescription = null,
                tint = AmberNotice,
                modifier = Modifier.size(12.dp)
            )
            Text(
                text = stringResource(R.string.locked_badge_label),
                style = MaterialTheme.typography.labelSmall,
                color = AmberNotice
            )
        }
    }
}

@Composable
private fun MetadataTag(text: String) {
    Surface(
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surfaceVariant
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
        )
    }
}

@Composable
private fun EmptyConfigsState(
    onOpenImport: () -> Unit
) {
    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.Center
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.padding(24.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Dns,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(48.dp)
            )
            Spacer(modifier = Modifier.height(14.dp))
            Text(
                text = stringResource(R.string.configs_empty_title),
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onBackground,
                textAlign = TextAlign.Center
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = stringResource(R.string.configs_empty_subtitle),
                style = MaterialTheme.typography.bodyMedium,
                color = MutedNoteText,
                textAlign = TextAlign.Center
            )
            Spacer(modifier = Modifier.height(18.dp))
            Button(onClick = onOpenImport) {
                Icon(
                    imageVector = Icons.Rounded.AddCircleOutline,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.action_import))
            }
        }
    }
}
