package com.moon.vpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * Manages persisted tunnel profiles (Trojan, VLESS, VMess), active selection,
 * imports, edits, deletions, and fallback to the bundled asset profile.
 */
object ConfigManager {
    private const val BUILTIN_PROFILE_ID = "builtin-youtube-trojan"
    private const val PROFILES_PREFS_NAME = "moon_vpn_profiles_store"
    private const val KEY_PROFILES_JSON = "profiles_json"
    private const val KEY_ACTIVE_ID = "active_profile_id"
    private const val KEY_INITIALIZED = "initialized_v3_empty"

    @Synchronized
    fun ensureInitialized(context: Context) {
        val prefs = context.getSharedPreferences(PROFILES_PREFS_NAME, Context.MODE_PRIVATE)
        if (prefs.getBoolean(KEY_INITIALIZED, false)) return

        val existingRaw = prefs.getString(KEY_PROFILES_JSON, null).orEmpty()
        val migrated = if (existingRaw.isNotBlank()) {
            ConfigParser.parseJsonProfiles(existingRaw)
                .filterNot { it.id == BUILTIN_PROFILE_ID || it.isBuiltIn }
        } else {
            emptyList()
        }
        val activeId = prefs.getString(KEY_ACTIVE_ID, null)
            ?.takeIf { id -> migrated.any { it.id == id } }
            ?: migrated.firstOrNull()?.id

        saveProfilesInternal(context, migrated, activeId)
    }

    @Synchronized
    fun loadProfiles(context: Context): List<TunnelProfile> {
        ensureInitialized(context)
        val prefs = context.getSharedPreferences(PROFILES_PREFS_NAME, Context.MODE_PRIVATE)
        val raw = prefs.getString(KEY_PROFILES_JSON, null).orEmpty()
        if (raw.isBlank()) return emptyList()
        return ConfigParser.parseJsonProfiles(raw)
    }

    @Synchronized
    fun getActiveProfileId(context: Context): String? {
        ensureInitialized(context)
        val prefs = context.getSharedPreferences(PROFILES_PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getString(KEY_ACTIVE_ID, null)
    }

    @Synchronized
    fun loadProfile(context: Context): TunnelProfile? {
        val profiles = loadProfiles(context)
        val activeId = getActiveProfileId(context)
        return profiles.firstOrNull { it.id == activeId }
            ?: profiles.firstOrNull()
    }

    @Synchronized
    fun setActiveProfile(context: Context, profileId: String): TunnelProfile? {
        val profiles = loadProfiles(context)
        val target = profiles.firstOrNull { it.id == profileId }
            ?: profiles.firstOrNull()
        context.getSharedPreferences(PROFILES_PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_ACTIVE_ID, target?.id)
            .apply()
        return target
    }

    @Synchronized
    fun addImportedProfiles(context: Context, imported: List<TunnelProfile>): List<TunnelProfile> {
        if (imported.isEmpty()) return loadProfiles(context)
        val existing = loadProfiles(context).toMutableList()
        val existingIds = existing.mapTo(mutableSetOf()) { it.id }
        var firstAddedId: String? = null
        for (item in imported) {
            val candidateId = item.id.takeIf { it.isNotBlank() && !existingIds.contains(it) }
                ?: UUID.randomUUID().toString()
            existingIds.add(candidateId)
            val normalized = item.copy(
                id = candidateId,
                isCustomOverride = true,
                isBuiltIn = false
            )
            existing.add(normalized)
            if (firstAddedId == null) firstAddedId = normalized.id
        }
        val activeId = getActiveProfileId(context)?.takeIf { id -> existing.any { it.id == id } }
            ?: firstAddedId
        saveProfilesInternal(context, existing, activeId)
        return existing
    }

    @Synchronized
    fun updateProfile(context: Context, updated: TunnelProfile): List<TunnelProfile> {
        val current = loadProfiles(context).toMutableList()
        val idx = current.indexOfFirst { it.id == updated.id }
        if (idx >= 0 && current[idx].isLocked) {
            return current
        }
        val normalized = updated.copy(
            rawClientName = if (updated.isLocked) {
                "${updated.protocol.label} • Moon Locked"
            } else {
                "${updated.protocol.label} • ${updated.v2rayConfig.host}:${updated.v2rayConfig.port}"
            },
            isCustomOverride = true,
            isBuiltIn = false
        )
        if (idx >= 0) {
            current[idx] = normalized
        } else {
            current.add(normalized)
        }
        val activeId = getActiveProfileId(context) ?: normalized.id
        saveProfilesInternal(context, current, activeId)
        return current
    }

    @Synchronized
    fun deleteProfile(context: Context, profileId: String): List<TunnelProfile> {
        val remaining = loadProfiles(context).filterNot { it.id == profileId }
        val currentActive = getActiveProfileId(context)
        val nextActive = if (currentActive == profileId) {
            remaining.firstOrNull()?.id
        } else {
            currentActive
        }
        saveProfilesInternal(context, remaining, nextActive)
        return remaining
    }

    private fun saveProfilesInternal(
        context: Context,
        profiles: List<TunnelProfile>,
        activeId: String?
    ) {
        val arr = JSONArray()
        for (p in profiles) {
            arr.put(ConfigParser.toJsonObject(p))
        }
        context.getSharedPreferences(PROFILES_PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PROFILES_JSON, arr.toString())
            .putString(KEY_ACTIVE_ID, activeId)
            .putBoolean(KEY_INITIALIZED, true)
            .apply()
    }
}
