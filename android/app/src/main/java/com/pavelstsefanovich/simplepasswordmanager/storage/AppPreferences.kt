package com.pavelstsefanovich.simplepasswordmanager.storage

import android.content.Context
import android.content.SharedPreferences
import com.pavelstsefanovich.simplepasswordmanager.model.AppSettings
import com.pavelstsefanovich.simplepasswordmanager.model.JsonCodec
import com.pavelstsefanovich.simplepasswordmanager.model.ThemeMode
import com.pavelstsefanovich.simplepasswordmanager.model.VaultRef
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

data class EncryptedSecretBlob(
    val ivBase64: String,
    val ciphertextBase64: String,
)

interface PreferencesStore {
    fun loadSettings(): AppSettings
    fun saveSettings(settings: AppSettings)
    fun loadLastVault(): VaultRef?
    fun saveLastVault(ref: VaultRef?)
    fun loadRecentVaults(): List<VaultRef>
    fun removeRecentVault(ref: VaultRef)
    fun hasBiometricBlob(vaultKey: String): Boolean
    fun loadBiometricBlob(vaultKey: String): EncryptedSecretBlob?
    fun saveBiometricBlob(vaultKey: String, blob: EncryptedSecretBlob)
    fun clearBiometricBlob(vaultKey: String)
}

class AppPreferences(context: Context) : PreferencesStore {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun loadSettings(): AppSettings {
        val theme = ThemeMode.fromKey(prefs.getString(KEY_THEME, ThemeMode.SYSTEM.key))
        val fg = prefs.getInt(KEY_FG_TIMEOUT_SEC, 300).coerceIn(30, 3600)
        val bg = prefs.getInt(KEY_BG_GRACE_SEC, 30).coerceIn(0, 600)
        val clip = prefs.getInt(KEY_CLIP_CLEAR_SEC, 30).coerceIn(5, 300)
        return AppSettings(
            themeMode = theme,
            foregroundTimeoutSec = fg,
            backgroundGraceSec = bg,
            clipboardClearSec = clip,
        )
    }

    override fun saveSettings(settings: AppSettings) {
        prefs.edit()
            .putString(KEY_THEME, settings.themeMode.key)
            .putInt(KEY_FG_TIMEOUT_SEC, settings.foregroundTimeoutSec.coerceIn(30, 3600))
            .putInt(KEY_BG_GRACE_SEC, settings.backgroundGraceSec.coerceIn(0, 600))
            .putInt(KEY_CLIP_CLEAR_SEC, settings.clipboardClearSec.coerceIn(5, 300))
            .apply()
    }

    override fun loadLastVault(): VaultRef? {
        val raw = prefs.getString(KEY_LAST_VAULT, null) ?: return null
        return JsonCodec.parseVaultRef(raw)
    }

    override fun saveLastVault(ref: VaultRef?) {
        val editor = prefs.edit()
        if (ref == null) {
            editor.remove(KEY_LAST_VAULT)
        } else {
            editor.putString(KEY_LAST_VAULT, JsonCodec.encodeVaultRef(ref))
            val updatedRecents = listOf(ref) + loadRecentVaults().filter { it.storageKey != ref.storageKey }
            val arr = JSONArray()
            updatedRecents.take(MAX_RECENTS).forEach { arr.put(JSONObject(JsonCodec.encodeVaultRef(it))) }
            editor.putString(KEY_RECENT_VAULTS, arr.toString())
        }
        editor.apply()
    }

    override fun loadRecentVaults(): List<VaultRef> {
        val raw = prefs.getString(KEY_RECENT_VAULTS, null) ?: return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    JsonCodec.parseVaultRef(arr.getJSONObject(i).toString())?.let(::add)
                }
            }
        }.getOrDefault(emptyList())
    }

    override fun removeRecentVault(ref: VaultRef) {
        val remaining = loadRecentVaults().filter { it.storageKey != ref.storageKey }
        val arr = JSONArray()
        remaining.forEach { arr.put(JSONObject(JsonCodec.encodeVaultRef(it))) }
        val editor = prefs.edit().putString(KEY_RECENT_VAULTS, arr.toString())
        if (loadLastVault()?.storageKey == ref.storageKey) {
            if (remaining.isNotEmpty()) {
                editor.putString(KEY_LAST_VAULT, JsonCodec.encodeVaultRef(remaining.first()))
            } else {
                editor.remove(KEY_LAST_VAULT)
            }
        }
        editor.apply()
    }

    override fun hasBiometricBlob(vaultKey: String): Boolean {
        return prefs.contains(biometricPrefKey(vaultKey))
    }

    override fun loadBiometricBlob(vaultKey: String): EncryptedSecretBlob? {
        val raw = prefs.getString(biometricPrefKey(vaultKey), null) ?: return null
        return runCatching {
            val obj = JSONObject(raw)
            EncryptedSecretBlob(
                ivBase64 = obj.getString("iv"),
                ciphertextBase64 = obj.getString("ct"),
            )
        }.getOrNull()
    }

    override fun saveBiometricBlob(vaultKey: String, blob: EncryptedSecretBlob) {
        val json = JSONObject().apply {
            put("iv", blob.ivBase64)
            put("ct", blob.ciphertextBase64)
        }.toString()
        prefs.edit().putString(biometricPrefKey(vaultKey), json).apply()
    }

    override fun clearBiometricBlob(vaultKey: String) {
        prefs.edit().remove(biometricPrefKey(vaultKey)).apply()
    }

    companion object {
        private const val PREFS_NAME = "spm_prefs"
        private const val KEY_THEME = "default_theme"
        private const val KEY_FG_TIMEOUT_SEC = "fg_timeout_sec"
        private const val KEY_BG_GRACE_SEC = "bg_grace_sec"
        private const val KEY_CLIP_CLEAR_SEC = "clip_clear_sec"
        private const val KEY_LAST_VAULT = "last_vault"
        private const val KEY_RECENT_VAULTS = "recent_vaults"
        private const val MAX_RECENTS = 5

        fun vaultDigestId(vaultKey: String): String {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(vaultKey.toByteArray(Charsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }.take(24)
        }

        private fun biometricPrefKey(vaultKey: String): String = "bio_${vaultDigestId(vaultKey)}"
    }
}
