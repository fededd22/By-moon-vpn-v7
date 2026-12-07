package com.moon.vpn

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.moon.vpn.engine.ServerPingTester
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class MoonVpnTab {
    HOME,
    CONFIGS,
    LOGS
}

data class ImportFeedback(
    val successCount: Int,
    val errorMessage: String? = null
)

data class PendingPasswordImport(
    val rawPayload: String,
    val switchToConfigsTab: Boolean,
    val wrongPassword: Boolean = false
)

data class VpnUiState(
    val profile: TunnelProfile? = null,
    val profiles: List<TunnelProfile> = emptyList(),
    val activeProfileId: String? = null,
    val status: ConnectionStatus = ConnectionStatus.Disconnected,
    val isDetailsExpanded: Boolean = false,
    val pingStates: Map<String, PingState> = emptyMap(),
    val logs: List<VpnLogEntry> = emptyList(),
    val selectedTab: MoonVpnTab = MoonVpnTab.HOME,
    val isPingingAll: Boolean = false,
    val importFeedback: ImportFeedback? = null,
    val pendingPasswordImport: PendingPasswordImport? = null
)

class VpnViewModel(application: Application) : AndroidViewModel(application) {
    private val profilesState = MutableStateFlow<List<TunnelProfile>>(emptyList())
    private val activeIdState = MutableStateFlow<String?>(null)
    private val detailsExpandedState = MutableStateFlow(false)
    private val pingStates = MutableStateFlow<Map<String, PingState>>(emptyMap())
    private val selectedTabState = MutableStateFlow(MoonVpnTab.HOME)
    private val pingingAllState = MutableStateFlow(false)
    private val importFeedbackState = MutableStateFlow<ImportFeedback?>(null)
    private val pendingPasswordImportState = MutableStateFlow<PendingPasswordImport?>(null)

    private val baseFlow = combine(
        profilesState,
        activeIdState,
        VpnRuntimeState.status,
        detailsExpandedState,
        pingStates
    ) { profiles, activeId, status, expanded, pings ->
        val activeProfile = profiles.firstOrNull { it.id == activeId }
            ?: profiles.firstOrNull()
        VpnUiState(
            profile = activeProfile,
            profiles = profiles,
            activeProfileId = activeProfile?.id,
            status = status,
            isDetailsExpanded = expanded,
            pingStates = pings
        )
    }

    private val metaFlow = combine(
        VpnLogManager.logs,
        selectedTabState,
        pingingAllState,
        importFeedbackState,
        pendingPasswordImportState
    ) { logs, tab, pingingAll, feedback, pendingPwd ->
        Triple(logs to tab, pingingAll to feedback, pendingPwd)
    }

    val uiState: StateFlow<VpnUiState> = combine(
        baseFlow,
        metaFlow
    ) { base, (logsAndTab, pingAndFeedback, pendingPwd) ->
        base.copy(
            logs = logsAndTab.first,
            selectedTab = logsAndTab.second,
            isPingingAll = pingAndFeedback.first,
            importFeedback = pingAndFeedback.second,
            pendingPasswordImport = pendingPwd
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = VpnUiState()
    )

    init {
        viewModelScope.launch(Dispatchers.IO) {
            reloadProfiles()
            VpnLogManager.info("APP", "By Moon VPN ready (Trojan / VLESS / VMess)")
        }
    }

    private fun reloadProfiles() {
        val ctx = getApplication<Application>()
        val loaded = ConfigManager.loadProfiles(ctx)
        val activeId = ConfigManager.getActiveProfileId(ctx)
        profilesState.value = loaded
        activeIdState.value = activeId
    }

    fun selectTab(tab: MoonVpnTab) {
        selectedTabState.value = tab
    }

    fun startVpnConnection(context: Context) {
        val intent = Intent(context, MoonVpnService::class.java).apply {
            action = MoonVpnService.ACTION_CONNECT
        }
        ContextCompat.startForegroundService(context, intent)
    }

    fun stopVpnConnection(context: Context) {
        val intent = Intent(context, MoonVpnService::class.java).apply {
            action = MoonVpnService.ACTION_DISCONNECT
        }
        context.startService(intent)
    }

    fun onVpnPermissionDenied() {
        VpnLogManager.warn("VPN", "VPN permission denied by user")
        VpnRuntimeState.setPermissionDenied()
    }

    fun toggleDetails() {
        detailsExpandedState.value = !detailsExpandedState.value
    }

    fun selectProfile(profileId: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val selected = ConfigManager.setActiveProfile(getApplication(), profileId)
            activeIdState.value = selected?.id
            if (selected != null) {
                VpnLogManager.info(
                    "CONFIG",
                    "Active profile switched to ${selected.displayName} (${selected.protocol.label})"
                )
            }
        }
    }

    fun saveOrUpdateProfile(profile: TunnelProfile) {
        viewModelScope.launch(Dispatchers.IO) {
            val existing = profilesState.value.any { it.id == profile.id }
            ConfigManager.updateProfile(getApplication(), profile)
            if (!existing) {
                ConfigManager.setActiveProfile(getApplication(), profile.id)
            }
            reloadProfiles()
            VpnLogManager.info(
                "CONFIG",
                "${if (existing) "Edited" else "Created"} profile ${profile.displayName} (${profile.protocol.label})"
            )
        }
    }

    fun deleteProfile(profileId: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val removed = profilesState.value.firstOrNull { it.id == profileId }
            ConfigManager.deleteProfile(getApplication(), profileId)
            pingStates.update { it - profileId }
            reloadProfiles()
            if (removed != null) {
                VpnLogManager.info("CONFIG", "Deleted profile ${removed.displayName}")
            }
        }
    }

    fun importFromText(rawText: String, switchToConfigsTab: Boolean = false) {
        viewModelScope.launch(Dispatchers.IO) {
            processImportResult(
                result = ConfigParser.parseImportWithPassword(rawText, password = null),
                switchToConfigsTab = switchToConfigsTab,
                sourceLabel = "text"
            )
        }
    }

    fun importFromFileUri(uri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            val content = runCatching {
                getApplication<Application>().contentResolver.openInputStream(uri)?.use { stream ->
                    stream.bufferedReader().readText()
                }
            }.getOrNull()

            if (content.isNullOrBlank()) {
                VpnLogManager.error("IMPORT", "Unable to read selected file")
                importFeedbackState.value = ImportFeedback(
                    successCount = 0,
                    errorMessage = getApplication<Application>().getString(R.string.import_error_file_read)
                )
                return@launch
            }

            processImportResult(
                result = ConfigParser.parseImportWithPassword(content, password = null),
                switchToConfigsTab = true,
                sourceLabel = "file"
            )
        }
    }

    fun submitImportPassword(password: String) {
        val pending = pendingPasswordImportState.value ?: return
        viewModelScope.launch(Dispatchers.IO) {
            val result = ConfigParser.parseImportWithPassword(pending.rawPayload, password = password)
            when (result) {
                is MoonImportResult.Success -> {
                    pendingPasswordImportState.value = null
                    applyImportedProfiles(result.profiles, pending.switchToConfigsTab, "encrypted moon")
                }
                is MoonImportResult.WrongPassword,
                is MoonImportResult.PasswordRequired -> {
                    pendingPasswordImportState.value = pending.copy(wrongPassword = true)
                }
                MoonImportResult.InvalidFormat -> {
                    pendingPasswordImportState.value = null
                    importFeedbackState.value = ImportFeedback(
                        successCount = 0,
                        errorMessage = getApplication<Application>().getString(R.string.import_error_invalid)
                    )
                }
            }
        }
    }

    fun cancelPasswordPrompt() {
        pendingPasswordImportState.value = null
    }

    private suspend fun processImportResult(
        result: MoonImportResult,
        switchToConfigsTab: Boolean,
        sourceLabel: String
    ) {
        when (result) {
            is MoonImportResult.PasswordRequired -> {
                pendingPasswordImportState.value = PendingPasswordImport(
                    rawPayload = result.rawPayload,
                    switchToConfigsTab = switchToConfigsTab,
                    wrongPassword = false
                )
            }
            is MoonImportResult.WrongPassword -> {
                pendingPasswordImportState.value = PendingPasswordImport(
                    rawPayload = result.rawPayload,
                    switchToConfigsTab = switchToConfigsTab,
                    wrongPassword = true
                )
            }
            MoonImportResult.InvalidFormat -> {
                VpnLogManager.warn("IMPORT", "Import from $sourceLabel failed: unrecognized format")
                importFeedbackState.value = ImportFeedback(
                    successCount = 0,
                    errorMessage = getApplication<Application>().getString(R.string.import_error_invalid)
                )
            }
            is MoonImportResult.Success -> {
                applyImportedProfiles(result.profiles, switchToConfigsTab, sourceLabel)
            }
        }
    }

    private suspend fun applyImportedProfiles(
        parsed: List<TunnelProfile>,
        switchToConfigsTab: Boolean,
        sourceLabel: String
    ) {
        ConfigManager.addImportedProfiles(getApplication(), parsed)
        if (profilesState.value.isEmpty() || parsed.size == 1) {
            ConfigManager.setActiveProfile(getApplication(), parsed.first().id)
        }
        reloadProfiles()
        val summary = parsed.joinToString {
            val lockTag = if (it.isLocked) ", Locked" else ""
            "${it.displayName} (${it.protocol.label}$lockTag)"
        }
        VpnLogManager.success("IMPORT", "Imported ${parsed.size} configuration(s) from $sourceLabel: $summary")
        importFeedbackState.value = ImportFeedback(successCount = parsed.size)
        if (switchToConfigsTab) {
            selectedTabState.value = MoonVpnTab.CONFIGS
        }
        parsed.forEach { profile ->
            pingProfileInternal(profile)
        }
    }

    fun clearImportFeedback() {
        importFeedbackState.value = null
    }

    fun exportToFileUri(uri: Uri, content: String, profileCount: Int) {
        viewModelScope.launch(Dispatchers.IO) {
            val saved = runCatching {
                getApplication<Application>().contentResolver.openOutputStream(uri)?.use { stream ->
                    stream.write(content.toByteArray(Charsets.UTF_8))
                    stream.flush()
                } != null
            }.getOrDefault(false)

            if (saved) {
                VpnLogManager.success("EXPORT", "Saved $profileCount configuration(s) to file")
                importFeedbackState.value = ImportFeedback(
                    successCount = profileCount,
                    errorMessage = getApplication<Application>().getString(R.string.export_file_saved)
                )
            } else {
                VpnLogManager.error("EXPORT", "Failed to save configuration file")
                importFeedbackState.value = ImportFeedback(
                    successCount = 0,
                    errorMessage = getApplication<Application>().getString(R.string.export_file_failed)
                )
            }
        }
    }

    fun notifyMessage(message: String) {
        importFeedbackState.value = ImportFeedback(successCount = 0, errorMessage = message)
    }

    fun pingProfile(profile: TunnelProfile) {
        viewModelScope.launch(Dispatchers.IO) {
            pingProfileInternal(profile)
        }
    }

    private suspend fun pingProfileInternal(profile: TunnelProfile) {
        pingStates.update { it + (profile.id to PingState.Testing) }
        val result = ServerPingTester.measurePing(profile = profile, logResult = true)
        pingStates.update { it + (profile.id to result) }
    }

    fun pingAllProfiles() {
        val currentProfiles = profilesState.value
        if (currentProfiles.isEmpty() || pingingAllState.value) return
        viewModelScope.launch {
            pingingAllState.value = true
            try {
                VpnLogManager.info("PING", "Testing latency for ${currentProfiles.size} configuration(s)...")
                withContext(Dispatchers.IO) {
                    coroutineScope {
                        currentProfiles.map { profile ->
                            async { pingProfileInternal(profile) }
                        }.awaitAll()
                    }
                }
            } finally {
                pingingAllState.value = false
            }
        }
    }

    fun clearLogs() {
        VpnLogManager.clear()
    }
}
