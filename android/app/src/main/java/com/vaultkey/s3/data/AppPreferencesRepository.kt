package com.vaultkey.s3.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.vaultkey.s3.crypto.BiometricKeyStoreManager
import com.vaultkey.s3.protocol.VaultEntrySummary
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.vaultKeyDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "vaultkey_s3_preferences"
)

/**
 * Pure, unit-testable helpers for zero-secret local entry organization (custom tag names + IDs only).
 */
object VaultOrganization {
    const val MAX_TAG_LENGTH = 24
    private const val LIST_SEP = "\u001E"
    private const val KV_SEP = "\u001F"

    fun normalizeTagName(raw: String): String {
        return raw
            .replace(LIST_SEP, "")
            .replace(KV_SEP, "")
            .trim()
            .replace(Regex("\\s+"), " ")
            .take(MAX_TAG_LENGTH)
    }

    /**
     * Adds a new custom tag if non-empty and not a case-insensitive duplicate.
     * Returns (updatedList, createdTagName) or null if blank/duplicate.
     */
    fun addCustomTag(existing: List<String>, rawName: String): Pair<List<String>, String>? {
        val clean = normalizeTagName(rawName)
        if (clean.isEmpty()) return null
        if (existing.any { it.equals(clean, ignoreCase = true) }) return null
        return (existing + clean) to clean
    }

    /**
     * Deletes a custom tag definition (case-insensitive) and clears it from all assigned entry IDs.
     */
    fun removeCustomTag(
        existing: List<String>,
        entryTags: Map<Int, String>,
        tagToRemove: String
    ): Pair<List<String>, Map<Int, String>> {
        val updatedList = existing.filterNot { it.equals(tagToRemove, ignoreCase = true) }
        val updatedMap = entryTags.filterValues { !it.equals(tagToRemove, ignoreCase = true) }
        return updatedList to updatedMap
    }

    fun encodeCustomTags(tags: List<String>): String =
        tags.map { normalizeTagName(it) }
            .filter { it.isNotEmpty() }
            .joinToString(LIST_SEP)

    fun decodeCustomTags(raw: String?): List<String> {
        if (raw.isNullOrBlank()) return emptyList()
        val seen = HashSet<String>()
        val out = mutableListOf<String>()
        raw.split(LIST_SEP).forEach { token ->
            val clean = normalizeTagName(token)
            if (clean.isNotEmpty() && seen.add(clean.lowercase())) {
                out.add(clean)
            }
        }
        return out
    }

    fun encodeEntryTags(map: Map<Int, String>): String =
        map.entries
            .sortedBy { it.key }
            .mapNotNull { (id, rawTag) ->
                val clean = normalizeTagName(rawTag)
                if (clean.isEmpty()) null else "$id$KV_SEP$clean"
            }
            .joinToString(LIST_SEP)

    fun decodeEntryTags(raw: String?): Map<Int, String> {
        if (raw.isNullOrBlank()) return emptyMap()
        val out = linkedMapOf<Int, String>()
        raw.split(LIST_SEP).forEach { token ->
            val parts = token.split(KV_SEP)
            if (parts.size == 2) {
                val id = parts[0].toIntOrNull()
                val clean = normalizeTagName(parts[1])
                if (id != null && clean.isNotEmpty()) {
                    out[id] = clean
                }
            }
        }
        return out
    }

    fun sortEntriesWithPins(
        entries: List<VaultEntrySummary>,
        pinnedIds: Set<Int>
    ): List<VaultEntrySummary> {
        if (pinnedIds.isEmpty()) return entries
        val (pinned, rest) = entries.partition { it.id in pinnedIds }
        return pinned + rest
    }

    fun sortEntriesEncrypted(entries: List<VaultEntrySummary>): List<VaultEntrySummary> {
        val (pinned, rest) = entries.partition { it.pinned }
        return pinned + rest
    }

    fun activeTagsFromEntries(
        entries: List<VaultEntrySummary>,
        suggestedOrder: List<String>
    ): List<String> {
        val used = linkedMapOf<String, String>()
        entries.forEach { e ->
            val clean = normalizeTagName(e.tag)
            if (clean.isNotEmpty()) {
                used.putIfAbsent(clean.lowercase(), clean)
            }
        }
        if (used.isEmpty()) return emptyList()
        val ordered = mutableListOf<String>()
        val seen = HashSet<String>()
        suggestedOrder.forEach { s ->
            val key = s.lowercase()
            used[key]?.let {
                if (seen.add(key)) ordered.add(it)
            }
        }
        used.forEach { (k, v) ->
            if (seen.add(k)) ordered.add(v)
        }
        return ordered
    }

    /**
     * Returns only custom tags currently assigned to at least one present vault entry,
     * preserving user-defined tag order.
     */
    fun activeTagsInUse(
        entries: List<VaultEntrySummary>,
        entryTags: Map<Int, String>,
        customTags: List<String>
    ): List<String> {
        val presentIds = entries.mapTo(HashSet()) { it.id }
        val usedLower = entryTags.entries
            .filter { it.key in presentIds }
            .mapTo(HashSet()) { it.value.lowercase() }
        if (usedLower.isEmpty()) return emptyList()
        val ordered = customTags.filter { it.lowercase() in usedLower }
        val orderedLower = ordered.mapTo(HashSet()) { it.lowercase() }
        val extras = entryTags.entries
            .filter { it.key in presentIds && it.value.lowercase() !in orderedLower }
            .map { it.value }
            .distinctBy { it.lowercase() }
        return ordered + extras
    }

    suspend fun bulkDeleteSequentially(
        ids: List<Int>,
        deleteOne: suspend (Int) -> Unit,
        onProgress: (done: Int, total: Int) -> Unit
    ): List<Int> {
        val deleted = ArrayList<Int>(ids.size)
        val total = ids.size
        ids.forEachIndexed { index, id ->
            deleteOne(id)
            deleted.add(id)
            onProgress(index + 1, total)
        }
        return deleted
    }
}

data class AppPreferences(
    val autoLockMinutes: Int = 5,
    val requireTouchForAutoType: Boolean = false,
    val disconnectUsbInBackground: Boolean = false,
    val winAltAutoType: Boolean = false,
    val biometricEnabled: Boolean = false,
    val biometricWrappedSecret: BiometricKeyStoreManager.WrappedSecret? = null,
    val themeMode: ThemeMode = ThemeMode.DARK,
    val pinnedEntryIds: Set<Int> = emptySet(),
    val customTags: List<String> = emptyList(),
    val entryTags: Map<Int, String> = emptyMap()
)

enum class ThemeMode(val wireValue: String, val label: String) {
    DARK("dark", "Dark"),
    LIGHT("light", "Light"),
    SYSTEM("system", "System");

    companion object {
        fun fromWire(value: String?): ThemeMode =
            entries.firstOrNull { it.wireValue == value } ?: DARK
    }
}

/**
 * Stores strictly non-secret companion app preferences (and optional Android Keystore-wrapped
 * biometric quick-unlock ciphertext + IV). Pins and custom tags store user tag names and integer
 * Entry IDs ONLY; no vault titles, usernames, plaintext passwords, or TOTP seeds touch disk.
 */
class AppPreferencesRepository(private val context: Context) {

    private val dataStore = context.applicationContext.vaultKeyDataStore

    val preferences: Flow<AppPreferences> = dataStore.data.map { prefs ->
        val cipher = prefs[KEY_BIOMETRIC_CIPHERTEXT]
        val iv = prefs[KEY_BIOMETRIC_IV]
        val wrapped = if (!cipher.isNullOrBlank() && !iv.isNullOrBlank()) {
            BiometricKeyStoreManager.WrappedSecret(cipher, iv)
        } else {
            null
        }
        val pinnedIds = prefs[KEY_PINNED_ENTRY_IDS]
            ?.mapNotNull { it.toIntOrNull() }
            ?.toSet()
            .orEmpty()
        val customTags = VaultOrganization.decodeCustomTags(prefs[KEY_CUSTOM_TAGS])
        val tagsMap = VaultOrganization.decodeEntryTags(prefs[KEY_ENTRY_TAGS])
        AppPreferences(
            autoLockMinutes = prefs[KEY_AUTO_LOCK_MINUTES] ?: 5,
            requireTouchForAutoType = prefs[KEY_REQUIRE_TOUCH] ?: false,
            disconnectUsbInBackground = prefs[KEY_DISCONNECT_USB_IN_BG] ?: false,
            winAltAutoType = prefs[KEY_WIN_ALT_AUTOTYPE] ?: false,
            biometricEnabled = (prefs[KEY_BIOMETRIC_ENABLED] ?: false) && wrapped != null,
            biometricWrappedSecret = wrapped,
            themeMode = ThemeMode.fromWire(prefs[KEY_THEME_MODE]),
            pinnedEntryIds = pinnedIds,
            customTags = customTags,
            entryTags = tagsMap
        )
    }

    suspend fun setAutoLockMinutes(minutes: Int) {
        dataStore.edit { it[KEY_AUTO_LOCK_MINUTES] = minutes.coerceIn(1, 30) }
    }

    suspend fun setRequireTouchForAutoType(requireTouch: Boolean) {
        dataStore.edit { it[KEY_REQUIRE_TOUCH] = requireTouch }
    }

    suspend fun setDisconnectUsbInBackground(enabled: Boolean) {
        dataStore.edit { it[KEY_DISCONNECT_USB_IN_BG] = enabled }
    }

    suspend fun setWinAltAutoType(enabled: Boolean) {
        dataStore.edit { it[KEY_WIN_ALT_AUTOTYPE] = enabled }
    }

    suspend fun registerSuggestedTags(tags: Iterable<String>) {
        val incoming = tags.map { VaultOrganization.normalizeTagName(it) }.filter { it.isNotEmpty() }
        if (incoming.isEmpty()) return
        dataStore.edit { prefs ->
            val current = VaultOrganization.decodeCustomTags(prefs[KEY_CUSTOM_TAGS]).toMutableList()
            var changed = false
            incoming.forEach { tag ->
                if (current.none { it.equals(tag, ignoreCase = true) }) {
                    current.add(tag)
                    changed = true
                }
            }
            if (changed) {
                prefs[KEY_CUSTOM_TAGS] = VaultOrganization.encodeCustomTags(current)
            }
        }
    }

    suspend fun setThemeMode(mode: ThemeMode) {
        dataStore.edit { it[KEY_THEME_MODE] = mode.wireValue }
    }

    suspend fun setPinnedIds(ids: Set<Int>, pinned: Boolean) {
        if (ids.isEmpty()) return
        dataStore.edit { prefs ->
            val current = prefs[KEY_PINNED_ENTRY_IDS]
                ?.mapNotNull { it.toIntOrNull() }
                ?.toMutableSet()
                ?: mutableSetOf()
            if (pinned) {
                current.addAll(ids)
            } else {
                current.removeAll(ids)
            }
            if (current.isEmpty()) {
                prefs.remove(KEY_PINNED_ENTRY_IDS)
            } else {
                prefs[KEY_PINNED_ENTRY_IDS] = current.map { it.toString() }.toSet()
            }
        }
    }

    suspend fun createAndAssignTag(rawName: String, ids: Set<Int>): String? {
        var createdName: String? = null
        dataStore.edit { prefs ->
            val existing = VaultOrganization.decodeCustomTags(prefs[KEY_CUSTOM_TAGS])
            val added = VaultOrganization.addCustomTag(existing, rawName) ?: return@edit
            val (updatedTags, canonical) = added
            createdName = canonical
            prefs[KEY_CUSTOM_TAGS] = VaultOrganization.encodeCustomTags(updatedTags)

            if (ids.isNotEmpty()) {
                val currentMap = VaultOrganization.decodeEntryTags(prefs[KEY_ENTRY_TAGS]).toMutableMap()
                ids.forEach { currentMap[it] = canonical }
                prefs[KEY_ENTRY_TAGS] = VaultOrganization.encodeEntryTags(currentMap)
            }
        }
        return createdName
    }

    suspend fun deleteCustomTag(tagName: String) {
        dataStore.edit { prefs ->
            val existing = VaultOrganization.decodeCustomTags(prefs[KEY_CUSTOM_TAGS])
            val currentMap = VaultOrganization.decodeEntryTags(prefs[KEY_ENTRY_TAGS])
            val (updatedTags, updatedMap) = VaultOrganization.removeCustomTag(existing, currentMap, tagName)

            if (updatedTags.isEmpty()) {
                prefs.remove(KEY_CUSTOM_TAGS)
            } else {
                prefs[KEY_CUSTOM_TAGS] = VaultOrganization.encodeCustomTags(updatedTags)
            }
            if (updatedMap.isEmpty()) {
                prefs.remove(KEY_ENTRY_TAGS)
            } else {
                prefs[KEY_ENTRY_TAGS] = VaultOrganization.encodeEntryTags(updatedMap)
            }
        }
    }

    suspend fun setTagForIds(ids: Set<Int>, tag: String?) {
        if (ids.isEmpty()) return
        val cleanTag = tag?.let { VaultOrganization.normalizeTagName(it) }?.takeIf { it.isNotEmpty() }
        dataStore.edit { prefs ->
            val current = VaultOrganization.decodeEntryTags(prefs[KEY_ENTRY_TAGS]).toMutableMap()
            if (cleanTag == null) {
                ids.forEach { current.remove(it) }
            } else {
                ids.forEach { current[it] = cleanTag }
            }
            if (current.isEmpty()) {
                prefs.remove(KEY_ENTRY_TAGS)
            } else {
                prefs[KEY_ENTRY_TAGS] = VaultOrganization.encodeEntryTags(current)
            }
        }
    }

    suspend fun removeMetadataForIds(ids: Collection<Int>) {
        if (ids.isEmpty()) return
        val idSet = ids.toSet()
        dataStore.edit { prefs ->
            val currentPins = prefs[KEY_PINNED_ENTRY_IDS]
                ?.mapNotNull { it.toIntOrNull() }
                ?.toMutableSet()
            if (currentPins != null && currentPins.removeAll(idSet)) {
                if (currentPins.isEmpty()) {
                    prefs.remove(KEY_PINNED_ENTRY_IDS)
                } else {
                    prefs[KEY_PINNED_ENTRY_IDS] = currentPins.map { it.toString() }.toSet()
                }
            }

            val currentTags = VaultOrganization.decodeEntryTags(prefs[KEY_ENTRY_TAGS]).toMutableMap()
            var tagsChanged = false
            idSet.forEach { id ->
                if (currentTags.remove(id) != null) {
                    tagsChanged = true
                }
            }
            if (tagsChanged) {
                if (currentTags.isEmpty()) {
                    prefs.remove(KEY_ENTRY_TAGS)
                } else {
                    prefs[KEY_ENTRY_TAGS] = VaultOrganization.encodeEntryTags(currentTags)
                }
            }
        }
    }

    suspend fun saveBiometricWrappedSecret(wrapped: BiometricKeyStoreManager.WrappedSecret) {
        dataStore.edit { prefs ->
            prefs[KEY_BIOMETRIC_ENABLED] = true
            prefs[KEY_BIOMETRIC_CIPHERTEXT] = wrapped.ciphertextBase64
            prefs[KEY_BIOMETRIC_IV] = wrapped.ivBase64
        }
    }

    suspend fun clearBiometricQuickUnlock() {
        dataStore.edit { prefs ->
            prefs[KEY_BIOMETRIC_ENABLED] = false
            prefs.remove(KEY_BIOMETRIC_CIPHERTEXT)
            prefs.remove(KEY_BIOMETRIC_IV)
        }
    }

    companion object {
        private val KEY_AUTO_LOCK_MINUTES = intPreferencesKey("auto_lock_minutes")
        private val KEY_REQUIRE_TOUCH = booleanPreferencesKey("require_touch_auto_type")
        private val KEY_DISCONNECT_USB_IN_BG = booleanPreferencesKey("disconnect_usb_in_bg")
        private val KEY_WIN_ALT_AUTOTYPE = booleanPreferencesKey("win_alt_auto_type")
        private val KEY_BIOMETRIC_ENABLED = booleanPreferencesKey("biometric_quick_unlock_enabled")
        private val KEY_BIOMETRIC_CIPHERTEXT = stringPreferencesKey("biometric_wrapped_ct")
        private val KEY_BIOMETRIC_IV = stringPreferencesKey("biometric_wrapped_iv")
        private val KEY_THEME_MODE = stringPreferencesKey("theme_mode")
        private val KEY_PINNED_ENTRY_IDS = stringSetPreferencesKey("pinned_entry_ids")
        private val KEY_CUSTOM_TAGS = stringPreferencesKey("custom_tags_list")
        private val KEY_ENTRY_TAGS = stringPreferencesKey("entry_tags_map")
    }
}
