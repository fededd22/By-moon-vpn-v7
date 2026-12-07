package com.moon.vpn.ui

import android.app.Activity
import android.net.VpnService
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.spring
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AddCircleOutline
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.IosShare
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.NetworkPing
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.StopCircle
import androidx.compose.material.icons.rounded.SwapHoriz
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.moon.vpn.ConnectionStatus
import com.moon.vpn.MoonVpnTab
import com.moon.vpn.PingState
import com.moon.vpn.R
import com.moon.vpn.TunnelProfile
import com.moon.vpn.VpnViewModel
import com.moon.vpn.ui.theme.AmberNotice
import com.moon.vpn.ui.theme.ConnectedGreen
import com.moon.vpn.ui.theme.ConnectedGreenContainer
import com.moon.vpn.ui.theme.CrispWhite
import com.moon.vpn.ui.theme.DisconnectRed
import com.moon.vpn.ui.theme.ErrorCoral
import com.moon.vpn.ui.theme.ErrorCoralContainer
import com.moon.vpn.ui.theme.MutedNoteText
import kotlinx.coroutines.delay
import java.util.Locale

@Composable
fun MoonVpnScreen(
    viewModel: VpnViewModel
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }

    var showImportDialog by remember { mutableStateOf(false) }
    var editingProfile by remember { mutableStateOf<TunnelProfile?>(null) }
    var showCreateManualDialog by remember { mutableStateOf(false) }
    var exportTargets by remember { mutableStateOf<List<TunnelProfile>?>(null) }
    var pendingExportFileContent by remember { mutableStateOf<Pair<String, Int>?>(null) }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            viewModel.startVpnConnection(context)
        } else {
            viewModel.onVpnPermissionDenied()
        }
    }

    val filePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.importFromFileUri(uri)
        }
    }

    val moonExportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val pending = pendingExportFileContent
        pendingExportFileContent = null
        if (uri != null && pending != null) {
            viewModel.exportToFileUri(uri, pending.first, pending.second)
        }
    }

    LaunchedEffect(uiState.importFeedback) {
        val feedback = uiState.importFeedback ?: return@LaunchedEffect
        val message = feedback.errorMessage
            ?: context.getString(R.string.import_success_count, feedback.successCount)
        snackbarHostState.showSnackbar(message)
        viewModel.clearImportFeedback()
    }

    if (uiState.selectedTab != MoonVpnTab.HOME) {
        BackHandler {
            viewModel.selectTab(MoonVpnTab.HOME)
        }
    }

    val isConnected = uiState.status is ConnectionStatus.Connected
    val isConnecting = uiState.status is ConnectionStatus.Connecting
    val backgroundColor = MaterialTheme.colorScheme.background
    val glowColor = if (isConnected) {
        ConnectedGreen.copy(alpha = 0.16f)
    } else {
        MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
    }

    val activeProfile = uiState.profile
    val activePing = if (activeProfile != null) {
        uiState.pingStates[activeProfile.id] ?: PingState.Idle
    } else {
        PingState.Idle
    }

    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = backgroundColor,
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            bottomBar = {
                MoonBottomNavigationBar(
                    selectedTab = uiState.selectedTab,
                    configsCount = uiState.profiles.size,
                    logsCount = uiState.logs.size,
                    onSelectTab = viewModel::selectTab
                )
            }
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .drawBehind {
                        drawCircle(
                            brush = Brush.radialGradient(
                                colors = listOf(glowColor, Color.Transparent),
                                center = Offset(size.width * 0.5f, size.height * 0.18f),
                                radius = size.minDimension * 0.72f
                            )
                        )
                    }
                    .padding(innerPadding),
                contentAlignment = Alignment.TopCenter
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .widthIn(max = 600.dp)
                ) {
                    when (uiState.selectedTab) {
                        MoonVpnTab.HOME -> {
                            HomeTabContent(
                                profile = activeProfile,
                                status = uiState.status,
                                pingState = activePing,
                                isDetailsExpanded = uiState.isDetailsExpanded,
                                isConnected = isConnected,
                                isConnecting = isConnecting,
                                hasProfiles = uiState.profiles.isNotEmpty(),
                                onToggleDetails = viewModel::toggleDetails,
                                onPingClick = {
                                    if (activeProfile != null) {
                                        viewModel.pingProfile(activeProfile)
                                    }
                                },
                                onEditClick = {
                                    if (activeProfile != null && !activeProfile.isLocked) {
                                        editingProfile = activeProfile
                                    }
                                },
                                onExportClick = {
                                    if (activeProfile != null) {
                                        exportTargets = listOf(activeProfile)
                                    }
                                },
                                onOpenImport = { showImportDialog = true },
                                onOpenLogs = { viewModel.selectTab(MoonVpnTab.LOGS) },
                                onConnectClick = {
                                    if (isConnected) {
                                        viewModel.stopVpnConnection(context)
                                    } else if (!isConnecting && activeProfile != null) {
                                        val prepareIntent = VpnService.prepare(context)
                                        if (prepareIntent != null) {
                                            vpnPermissionLauncher.launch(prepareIntent)
                                        } else {
                                            viewModel.startVpnConnection(context)
                                        }
                                    }
                                }
                            )
                        }

                        MoonVpnTab.CONFIGS -> {
                            ConfigsTab(
                                profiles = uiState.profiles,
                                activeProfileId = uiState.activeProfileId,
                                status = uiState.status,
                                pingStates = uiState.pingStates,
                                isPingingAll = uiState.isPingingAll,
                                onSelectProfile = viewModel::selectProfile,
                                onEditProfile = {
                                    if (!it.isLocked) {
                                        editingProfile = it
                                    }
                                },
                                onDeleteProfile = viewModel::deleteProfile,
                                onPingProfile = viewModel::pingProfile,
                                onPingAll = viewModel::pingAllProfiles,
                                onOpenImport = { showImportDialog = true },
                                onExportProfile = { exportTargets = listOf(it) },
                                onExportAll = {
                                    if (uiState.profiles.isNotEmpty()) {
                                        exportTargets = uiState.profiles
                                    }
                                }
                            )
                        }

                        MoonVpnTab.LOGS -> {
                            LogsTab(
                                logs = uiState.logs,
                                status = uiState.status,
                                activePingState = activePing,
                                onPingActive = {
                                    if (activeProfile != null) {
                                        viewModel.pingProfile(activeProfile)
                                    }
                                },
                                onClearLogs = viewModel::clearLogs
                            )
                        }
                    }
                }
            }

            if (showImportDialog) {
                ImportConfigDialog(
                    onDismiss = { showImportDialog = false },
                    onImportText = { raw ->
                        viewModel.importFromText(rawText = raw, switchToConfigsTab = true)
                    },
                    onPickFileClick = {
                        filePickerLauncher.launch(arrayOf("*/*"))
                    },
                    onManualAddClick = {
                        showCreateManualDialog = true
                    }
                )
            }

            editingProfile?.let { target ->
                EditTunnelProfileDialog(
                    initialProfile = target,
                    onDismiss = { editingProfile = null },
                    onSave = { updated ->
                        viewModel.saveOrUpdateProfile(updated)
                        editingProfile = null
                    }
                )
            }

            if (showCreateManualDialog) {
                EditTunnelProfileDialog(
                    initialProfile = null,
                    onDismiss = { showCreateManualDialog = false },
                    onSave = { created ->
                        viewModel.saveOrUpdateProfile(created)
                        showCreateManualDialog = false
                        viewModel.selectTab(MoonVpnTab.CONFIGS)
                    }
                )
            }

            exportTargets?.let { targets ->
                ExportConfigDialog(
                    profiles = targets,
                    onDismiss = { exportTargets = null },
                    onSaveMoonFile = { suggestedFileName, moonContent ->
                        pendingExportFileContent = moonContent to targets.size
                        moonExportLauncher.launch(suggestedFileName)
                    },
                    onCopied = { msg ->
                        viewModel.notifyMessage(msg)
                    }
                )
            }

            uiState.pendingPasswordImport?.let { pending ->
                UnlockConfigPasswordDialog(
                    wrongPassword = pending.wrongPassword,
                    onDismiss = viewModel::cancelPasswordPrompt,
                    onSubmitPassword = viewModel::submitImportPassword
                )
            }
        }
    }
}

@Composable
private fun MoonBottomNavigationBar(
    selectedTab: MoonVpnTab,
    configsCount: Int,
    logsCount: Int,
    onSelectTab: (MoonVpnTab) -> Unit
) {
    NavigationBar(
        containerColor = MaterialTheme.colorScheme.surface,
        windowInsets = WindowInsets.navigationBars
    ) {
        val itemColors = NavigationBarItemDefaults.colors(
            selectedIconColor = MaterialTheme.colorScheme.primary,
            selectedTextColor = MaterialTheme.colorScheme.primary,
            indicatorColor = MaterialTheme.colorScheme.primaryContainer,
            unselectedIconColor = MutedNoteText,
            unselectedTextColor = MutedNoteText
        )

        NavigationBarItem(
            selected = selectedTab == MoonVpnTab.HOME,
            onClick = { onSelectTab(MoonVpnTab.HOME) },
            icon = { Icon(Icons.Rounded.Home, contentDescription = stringResource(R.string.nav_home)) },
            label = { Text(stringResource(R.string.nav_home), style = MaterialTheme.typography.labelSmall) },
            colors = itemColors,
            modifier = Modifier.testTag("nav_home")
        )

        NavigationBarItem(
            selected = selectedTab == MoonVpnTab.CONFIGS,
            onClick = { onSelectTab(MoonVpnTab.CONFIGS) },
            icon = { Icon(Icons.Rounded.Dns, contentDescription = stringResource(R.string.nav_configs)) },
            label = {
                Text(
                    text = "${stringResource(R.string.nav_configs)} ($configsCount)",
                    style = MaterialTheme.typography.labelSmall
                )
            },
            colors = itemColors,
            modifier = Modifier.testTag("nav_configs")
        )

        NavigationBarItem(
            selected = selectedTab == MoonVpnTab.LOGS,
            onClick = { onSelectTab(MoonVpnTab.LOGS) },
            icon = { Icon(Icons.Rounded.Terminal, contentDescription = stringResource(R.string.nav_logs)) },
            label = {
                Text(
                    text = if (logsCount > 0) "${stringResource(R.string.nav_logs)} ($logsCount)" else stringResource(R.string.nav_logs),
                    style = MaterialTheme.typography.labelSmall
                )
            },
            colors = itemColors,
            modifier = Modifier.testTag("nav_logs")
        )
    }
}

@Composable
private fun HomeTabContent(
    profile: TunnelProfile?,
    status: ConnectionStatus,
    pingState: PingState,
    isDetailsExpanded: Boolean,
    isConnected: Boolean,
    isConnecting: Boolean,
    hasProfiles: Boolean,
    onToggleDetails: () -> Unit,
    onPingClick: () -> Unit,
    onEditClick: () -> Unit,
    onExportClick: () -> Unit,
    onOpenImport: () -> Unit,
    onOpenLogs: () -> Unit,
    onConnectClick: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 18.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        BrandHeader()

        Spacer(modifier = Modifier.height(20.dp))

        if (profile != null) {
            ProfileStatusCard(
                profile = profile,
                status = status,
                pingState = pingState,
                isDetailsExpanded = isDetailsExpanded,
                onToggleDetails = onToggleDetails,
                onPingClick = onPingClick,
                onEditClick = onEditClick,
                onExportClick = onExportClick
            )
        } else {
            EmptyActiveProfileCard(onOpenImport = onOpenImport)
        }

        Spacer(modifier = Modifier.height(18.dp))

        Button(
            onClick = onConnectClick,
            enabled = !isConnecting && (hasProfiles || isConnected),
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp)
                .minimumInteractiveComponentSize()
                .testTag("connect_button"),
            shape = MaterialTheme.shapes.medium,
            colors = ButtonDefaults.buttonColors(
                containerColor = when {
                    isConnected -> DisconnectRed
                    else -> MaterialTheme.colorScheme.primary
                },
                contentColor = when {
                    isConnected -> CrispWhite
                    else -> MaterialTheme.colorScheme.onPrimary
                },
                disabledContainerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.5f),
                disabledContentColor = MaterialTheme.colorScheme.onPrimary
            )
        ) {
            when {
                isConnecting -> {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.5.dp,
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        text = stringResource(R.string.action_connecting),
                        style = MaterialTheme.typography.titleMedium
                    )
                }
                isConnected -> {
                    Icon(
                        imageVector = Icons.Rounded.StopCircle,
                        contentDescription = stringResource(R.string.cd_disconnect_icon),
                        modifier = Modifier.size(22.dp)
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        text = stringResource(R.string.action_disconnect),
                        style = MaterialTheme.typography.titleMedium
                    )
                }
                else -> {
                    Icon(
                        imageVector = Icons.Rounded.PowerSettingsNew,
                        contentDescription = stringResource(R.string.cd_connect_icon),
                        modifier = Modifier.size(22.dp)
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        text = stringResource(R.string.action_connect),
                        style = MaterialTheme.typography.titleMedium
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = onOpenImport,
                modifier = Modifier
                    .weight(1f)
                    .minimumInteractiveComponentSize()
                    .testTag("home_import_button"),
                shape = MaterialTheme.shapes.small,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.65f)),
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 10.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.AddCircleOutline,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text(
                    text = stringResource(R.string.action_import),
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 1
                )
            }

            OutlinedButton(
                onClick = onPingClick,
                enabled = profile != null,
                modifier = Modifier
                    .weight(1f)
                    .minimumInteractiveComponentSize()
                    .testTag("home_ping_button"),
                shape = MaterialTheme.shapes.small,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 10.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.NetworkPing,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text(
                    text = stringResource(R.string.ping_action),
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 1
                )
            }

            OutlinedButton(
                onClick = onOpenLogs,
                modifier = Modifier
                    .weight(1f)
                    .minimumInteractiveComponentSize()
                    .testTag("home_logs_button"),
                shape = MaterialTheme.shapes.small,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 10.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.Terminal,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text(
                    text = stringResource(R.string.nav_logs),
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 1
                )
            }
        }

        Spacer(modifier = Modifier.height(18.dp))

        EngineReadyFooter()
    }
}

@Composable
private fun BrandHeader() {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier.fillMaxWidth()
    ) {
        Surface(
            modifier = Modifier.size(64.dp),
            shape = CircleShape,
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
        ) {
            Image(
                painter = painterResource(id = R.drawable.app_icon_moon_1796262481164),
                contentDescription = stringResource(R.string.cd_moon_emblem),
                modifier = Modifier
                    .fillMaxSize()
                    .clip(CircleShape),
                contentScale = ContentScale.Crop
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        Text(
            text = "☾  ${stringResource(R.string.brand_title)}",
            style = MaterialTheme.typography.headlineLarge.copy(textDirection = TextDirection.Ltr),
            color = MaterialTheme.colorScheme.onBackground,
            textAlign = TextAlign.Center
        )

        Spacer(modifier = Modifier.height(2.dp))

        Text(
            text = stringResource(R.string.brand_subtitle),
            style = MaterialTheme.typography.labelMedium.copy(textDirection = TextDirection.Ltr),
            color = MaterialTheme.colorScheme.secondary,
            textAlign = TextAlign.Center
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ProfileStatusCard(
    profile: TunnelProfile,
    status: ConnectionStatus,
    pingState: PingState,
    isDetailsExpanded: Boolean,
    onToggleDetails: () -> Unit,
    onPingClick: () -> Unit,
    onEditClick: () -> Unit,
    onExportClick: () -> Unit
) {
    val isTunnelLocked = status is ConnectionStatus.Connecting || status is ConnectionStatus.Connected
    val statusText = when (status) {
        ConnectionStatus.Disconnected -> stringResource(R.string.status_disconnected)
        ConnectionStatus.Connecting -> stringResource(R.string.status_connecting)
        is ConnectionStatus.Connected -> stringResource(R.string.status_connected)
        is ConnectionStatus.Error -> stringResource(R.string.status_connection_failed)
        ConnectionStatus.PermissionDenied -> stringResource(R.string.status_permission_denied)
    }
    val statusColor = when (status) {
        ConnectionStatus.Disconnected -> MaterialTheme.colorScheme.onSurfaceVariant
        ConnectionStatus.Connecting -> MaterialTheme.colorScheme.primary
        is ConnectionStatus.Connected -> ConnectedGreen
        is ConnectionStatus.Error -> ErrorCoral
        ConnectionStatus.PermissionDenied -> MaterialTheme.colorScheme.tertiary
    }
    val statusContainer = when (status) {
        is ConnectionStatus.Connected -> ConnectedGreenContainer
        is ConnectionStatus.Error -> ErrorCoralContainer
        ConnectionStatus.PermissionDenied -> MaterialTheme.colorScheme.tertiaryContainer
        else -> MaterialTheme.colorScheme.surfaceVariant
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("profile_status_card"),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(
            width = 1.dp,
            color = if (status is ConnectionStatus.Connected) {
                ConnectedGreen.copy(alpha = 0.45f)
            } else {
                MaterialTheme.colorScheme.outline
            }
        ),
        tonalElevation = 2.dp
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = profile.displayName,
                        style = MaterialTheme.typography.headlineSmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = if (profile.isLocked) {
                            "${profile.protocol.label} • ${stringResource(R.string.locked_badge_label)}"
                        } else {
                            profile.rawClientName
                        },
                        style = MaterialTheme.typography.labelSmall.copy(
                            textDirection = if (profile.isLocked) TextDirection.Rtl else TextDirection.Ltr
                        ),
                        color = if (profile.isLocked) AmberNotice else MutedNoteText,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                Spacer(modifier = Modifier.width(8.dp))

                PingStatusBadge(
                    pingState = pingState,
                    onClick = onPingClick,
                    modifier = Modifier.testTag("home_ping_badge")
                )
            }

            Spacer(modifier = Modifier.height(14.dp))

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.small,
                color = statusContainer
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 12.dp)
                        .testTag("status_banner"),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center
                    ) {
                        when (status) {
                            ConnectionStatus.Connecting -> {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp,
                                    color = statusColor
                                )
                            }
                            is ConnectionStatus.Connected -> {
                                Icon(
                                    imageVector = Icons.Rounded.CheckCircle,
                                    contentDescription = stringResource(R.string.cd_shield_status),
                                    tint = statusColor,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                            is ConnectionStatus.Error -> {
                                Icon(
                                    imageVector = Icons.Rounded.ErrorOutline,
                                    contentDescription = stringResource(R.string.cd_shield_status),
                                    tint = statusColor,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                            else -> {
                                Icon(
                                    imageVector = Icons.Rounded.Shield,
                                    contentDescription = stringResource(R.string.cd_shield_status),
                                    tint = statusColor,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = statusText,
                            style = MaterialTheme.typography.bodyLarge.copy(
                                textDirection = TextDirection.Rtl
                            ),
                            color = statusColor,
                            textAlign = TextAlign.Center
                        )
                    }

                    if (status is ConnectionStatus.Connected) {
                        ConnectedTelemetryRow(status = status)
                    }

                    if (status is ConnectionStatus.Error) {
                        Text(
                            text = status.reason,
                            style = MaterialTheme.typography.labelSmall.copy(
                                textDirection = TextDirection.Ltr
                            ),
                            color = statusColor.copy(alpha = 0.9f),
                            textAlign = TextAlign.Center,
                            maxLines = 3,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(top = 6.dp)
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                ProtocolChip(
                    icon = Icons.Rounded.Lock,
                    label = profile.protocol.label
                )
                ProtocolChip(
                    icon = Icons.Rounded.SwapHoriz,
                    label = profile.v2rayConfig.transportNetwork
                )
                ProtocolChip(
                    icon = if (profile.isLocked) Icons.Rounded.Lock else Icons.Rounded.Public,
                    label = if (profile.isLocked) {
                        stringResource(R.string.locked_server_hidden)
                    } else {
                        "${profile.v2rayConfig.host}:${profile.v2rayConfig.port}"
                    }
                )
            }

            Spacer(modifier = Modifier.height(12.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.6f))

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(MaterialTheme.shapes.small)
                    .minimumInteractiveComponentSize()
                    .clickable(
                        onClickLabel = stringResource(R.string.cd_profile_toggle),
                        onClick = onToggleDetails
                    )
                    .padding(horizontal = 8.dp, vertical = 8.dp)
                    .testTag("profile_details_toggle"),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = if (isDetailsExpanded) {
                        stringResource(R.string.action_hide_details)
                    } else {
                        stringResource(R.string.action_profile_details)
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.secondary
                )
                Icon(
                    imageVector = if (isDetailsExpanded) {
                        Icons.Rounded.ExpandLess
                    } else {
                        Icons.Rounded.ExpandMore
                    },
                    contentDescription = stringResource(R.string.cd_profile_toggle),
                    tint = MaterialTheme.colorScheme.secondary
                )
            }

            AnimatedVisibility(
                visible = isDetailsExpanded,
                enter = fadeIn(spring()) + expandVertically(spring()),
                exit = fadeOut(spring()) + shrinkVertically(spring())
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    val maskedValue = stringResource(R.string.locked_value_masked)
                    ConfigRow(
                        label = stringResource(R.string.label_tunnel_type),
                        value = profile.protocol.label
                    )
                    ConfigRow(
                        label = stringResource(R.string.label_transport),
                        value = profile.v2rayConfig.transportNetwork
                    )
                    ConfigRow(
                        label = stringResource(R.string.label_security),
                        value = if (profile.v2rayConfig.security.equals("none", ignoreCase = true)) "None" else "TLS"
                    )
                    ConfigRow(
                        label = stringResource(R.string.label_server),
                        value = if (profile.isLocked) maskedValue else "${profile.v2rayConfig.host}:${profile.v2rayConfig.port}"
                    )
                    if (profile.v2rayConfig.serverNameIndication.isNotEmpty()) {
                        ConfigRow(
                            label = stringResource(R.string.label_sni),
                            value = if (profile.isLocked) maskedValue else profile.v2rayConfig.serverNameIndication
                        )
                    }
                    if (profile.v2rayConfig.transportNetwork.equals("WebSocket", ignoreCase = true)) {
                        ConfigRow(
                            label = stringResource(R.string.label_ws_path),
                            value = if (profile.isLocked) maskedValue else profile.v2rayConfig.wsPath
                        )
                        if (profile.v2rayConfig.wsHeaderHost.isNotEmpty()) {
                            ConfigRow(
                                label = stringResource(R.string.label_ws_host),
                                value = if (profile.isLocked) maskedValue else profile.v2rayConfig.wsHeaderHost
                            )
                        }
                    }

                    if (profile.isLocked) {
                        Text(
                            text = stringResource(R.string.locked_edit_disabled_hint),
                            style = MaterialTheme.typography.labelSmall,
                            color = AmberNotice
                        )
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 6.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        OutlinedButton(
                            onClick = onEditClick,
                            enabled = !isTunnelLocked && !profile.isLocked,
                            modifier = Modifier
                                .weight(1f)
                                .minimumInteractiveComponentSize()
                                .testTag("edit_profile_button"),
                            shape = MaterialTheme.shapes.small,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Edit,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = stringResource(R.string.action_edit_profile),
                                style = MaterialTheme.typography.labelSmall
                            )
                        }

                        OutlinedButton(
                            onClick = onExportClick,
                            modifier = Modifier
                                .weight(1f)
                                .minimumInteractiveComponentSize()
                                .testTag("export_profile_button"),
                            shape = MaterialTheme.shapes.small,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.65f))
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.IosShare,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = stringResource(R.string.action_export),
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun EmptyActiveProfileCard(
    onOpenImport: () -> Unit
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("empty_active_profile_card"),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        tonalElevation = 2.dp
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Dns,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(36.dp)
            )
            Text(
                text = stringResource(R.string.home_no_profile_title),
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
                textAlign = TextAlign.Center
            )
            Text(
                text = stringResource(R.string.home_no_profile_subtitle),
                style = MaterialTheme.typography.bodyMedium,
                color = MutedNoteText,
                textAlign = TextAlign.Center
            )
            Spacer(modifier = Modifier.height(4.dp))
            OutlinedButton(
                onClick = onOpenImport,
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .testTag("empty_home_import_button"),
                shape = MaterialTheme.shapes.small,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.7f))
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
}

@Composable
private fun ConnectedTelemetryRow(status: ConnectionStatus.Connected) {
    var elapsedSeconds by remember(status.connectedAtMillis) {
        mutableLongStateOf(((System.currentTimeMillis() - status.connectedAtMillis) / 1000L).coerceAtLeast(0L))
    }

    LaunchedEffect(status.connectedAtMillis) {
        while (true) {
            elapsedSeconds = ((System.currentTimeMillis() - status.connectedAtMillis) / 1000L).coerceAtLeast(0L)
            delay(1000L)
        }
    }

    val mins = elapsedSeconds / 60L
    val secs = elapsedSeconds % 60L
    val durationFormatted = String.format(Locale.US, "%02d:%02d", mins, secs)

    Spacer(modifier = Modifier.height(8.dp))
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceEvenly,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = "↑ ${formatBytes(status.txBytes)}",
            style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
            color = ConnectedGreen.copy(alpha = 0.9f)
        )
        Text(
            text = durationFormatted,
            style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
            color = CrispWhite
        )
        Text(
            text = "↓ ${formatBytes(status.rxBytes)}",
            style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
            color = ConnectedGreen.copy(alpha = 0.9f)
        )
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
    val mb = kb / 1024.0
    if (mb < 1024.0) return String.format(Locale.US, "%.2f MB", mb)
    val gb = mb / 1024.0
    return String.format(Locale.US, "%.2f GB", gb)
}

@Composable
private fun ProtocolChip(
    icon: ImageVector,
    label: String
) {
    Surface(
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surfaceVariant,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.7f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(14.dp)
            )
            Spacer(modifier = Modifier.width(6.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun ConfigRow(
    label: String,
    value: String
) {
    if (value.length > 26) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MutedNoteText
            )
            Text(
                text = value,
                style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
                color = MaterialTheme.colorScheme.onSurface,
                textAlign = TextAlign.Left,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.fillMaxWidth()
            )
        }
    } else {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MutedNoteText,
                modifier = Modifier.padding(end = 12.dp)
            )
            Text(
                text = value,
                style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
                color = MaterialTheme.colorScheme.onSurface,
                textAlign = TextAlign.End
            )
        }
    }
}

@Composable
private fun EngineReadyFooter() {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 8.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = Icons.Rounded.Lock,
            contentDescription = null,
            tint = MutedNoteText,
            modifier = Modifier.size(15.dp)
        )
        Spacer(modifier = Modifier.width(8.dp))
        Text(
            text = stringResource(R.string.footer_engine_ready),
            style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Rtl),
            color = MutedNoteText,
            textAlign = TextAlign.Center
        )
    }
}
