package com.pavelstsefanovich.simplepasswordmanager.model

import org.json.JSONArray
import org.json.JSONObject

enum class VaultSourceType {
    SAF,
    LOCAL,
}

data class VaultRef(
    val type: VaultSourceType,
    val uriOrPath: String,
    val displayName: String,
    val isWritable: Boolean = true,
) {
    val storageKey: String
        get() = "${type.name}:$uriOrPath"
}

data class VaultInfo(
    val formatVersion: Int,
    val schemaVersion: Int,
    val revision: Long,
    val secretCount: Int,
    val createdAt: String,
    val updatedAt: String,
    val readOnly: Boolean,
    val kdfMemoryKiB: Long,
    val kdfIterations: Long,
    val kdfParallelism: Int,
)

data class SecretSummary(
    val id: Long,
    val name: String,
    val identity: String,
    val url: String,
    val createdAt: String,
    val updatedAt: String,
)

data class SecretDetail(
    val id: Long,
    val name: String,
    val identity: String,
    val secret: String,
    val url: String,
    val notes: String,
    val createdAt: String,
    val updatedAt: String,
)

data class SecretDraft(
    val id: Long = 0L,
    val name: String = "",
    val identity: String = "",
    val secret: String = "",
    val url: String = "",
    val notes: String = "",
)

data class ConflictReport(
    val hasConflict: Boolean,
    val openedRevision: Long,
    val remoteRevision: Long,
    val remoteUpdated: String,
    val detailsKnown: Boolean,
    val message: String,
)

enum class ThemeMode(val key: String) {
    SYSTEM("system"),
    LIGHT("light"),
    DARK("dark");

    companion object {
        fun fromKey(raw: String?): ThemeMode {
            return when (raw?.trim()?.lowercase()) {
                "light" -> LIGHT
                "dark" -> DARK
                else -> SYSTEM
            }
        }
    }
}

data class AppSettings(
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val foregroundTimeoutSec: Int = 300,
    val backgroundGraceSec: Int = 30,
    val clipboardClearSec: Int = 30,
)

object JsonCodec {
    fun parseVaultInfo(rawJson: String): VaultInfo {
        val obj = JSONObject(rawJson)
        val kdf = obj.optJSONObject("kdf")
        return VaultInfo(
            formatVersion = obj.optInt("format_version", 1),
            schemaVersion = obj.optInt("schema_version", 1),
            revision = obj.optLong("revision", 1L),
            secretCount = obj.optInt("secret_count", 0),
            createdAt = obj.optString("created_at", ""),
            updatedAt = obj.optString("updated_at", ""),
            readOnly = obj.optBoolean("read_only", true),
            kdfMemoryKiB = kdf?.optLong("memory_kib", 65536L) ?: 65536L,
            kdfIterations = kdf?.optLong("iterations", 3L) ?: 3L,
            kdfParallelism = kdf?.optInt("parallelism", 4) ?: 4,
        )
    }

    fun parseSecretSummaries(rawJson: String): List<SecretSummary> {
        val trimmed = rawJson.trim()
        if (trimmed.isEmpty() || trimmed == "null") return emptyList()
        val arr = JSONArray(trimmed)
        val out = ArrayList<SecretSummary>(arr.length())
        for (i in 0 until arr.length()) {
            val obj = arr.getJSONObject(i)
            out.add(
                SecretSummary(
                    id = obj.getLong("id"),
                    name = obj.optString("name", ""),
                    identity = obj.optString("identity", ""),
                    url = obj.optString("url", ""),
                    createdAt = obj.optString("created_at", ""),
                    updatedAt = obj.optString("updated_at", ""),
                )
            )
        }
        return out
    }

    fun parseSecretDetail(rawJson: String): SecretDetail {
        val obj = JSONObject(rawJson)
        return SecretDetail(
            id = obj.getLong("id"),
            name = obj.optString("name", ""),
            identity = obj.optString("identity", ""),
            secret = obj.optString("secret", ""),
            url = obj.optString("url", ""),
            notes = obj.optString("notes", ""),
            createdAt = obj.optString("created_at", ""),
            updatedAt = obj.optString("updated_at", ""),
        )
    }

    fun encodeSecretDraft(draft: SecretDraft): String {
        val obj = JSONObject()
        if (draft.id > 0L) {
            obj.put("id", draft.id)
        }
        obj.put("name", draft.name)
        obj.put("identity", draft.identity)
        obj.put("secret", draft.secret)
        obj.put("url", draft.url)
        obj.put("notes", draft.notes)
        return obj.toString()
    }

    fun parseConflictReport(rawJson: String): ConflictReport {
        val obj = JSONObject(rawJson)
        return ConflictReport(
            hasConflict = obj.optBoolean("has_conflict", false),
            openedRevision = obj.optLong("opened_revision", 0L),
            remoteRevision = obj.optLong("remote_revision", 0L),
            remoteUpdated = obj.optString("remote_updated", ""),
            detailsKnown = obj.optBoolean("details_known", false),
            message = obj.optString("message", ""),
        )
    }

    fun encodeVaultRef(ref: VaultRef): String {
        return JSONObject().apply {
            put("type", ref.type.name)
            put("uriOrPath", ref.uriOrPath)
            put("displayName", ref.displayName)
            put("isWritable", ref.isWritable)
        }.toString()
    }

    fun parseVaultRef(rawJson: String): VaultRef? {
        return runCatching {
            val obj = JSONObject(rawJson)
            VaultRef(
                type = VaultSourceType.valueOf(obj.getString("type")),
                uriOrPath = obj.getString("uriOrPath"),
                displayName = obj.getString("displayName"),
                isWritable = obj.optBoolean("isWritable", true),
            )
        }.getOrNull()
    }
}
