package com.pavelstsefanovich.simplepasswordmanager.vault

import com.pavelstsefanovich.simplepasswordmanager.model.ConflictReport
import com.pavelstsefanovich.simplepasswordmanager.model.SecretDetail
import com.pavelstsefanovich.simplepasswordmanager.model.SecretDraft
import com.pavelstsefanovich.simplepasswordmanager.model.SecretSummary
import com.pavelstsefanovich.simplepasswordmanager.model.VaultInfo

/**
 * Abstraction over gomobile's pkg/mobile bindings so ViewModel & conflict workflows
 * can be verified cleanly on the JVM without loading native JNI libraries.
 */
interface VaultSession {
    fun info(): VaultInfo
    fun isReadOnly(): Boolean
    fun setReadOnly(readOnly: Boolean)
    fun listSecretSummaries(query: String): List<SecretSummary>
    fun getSecret(id: Long): SecretDetail
    fun addSecret(draft: SecretDraft): SecretDetail
    fun updateSecret(draft: SecretDraft): SecretDetail
    fun deleteSecret(id: Long)
    fun changePassword(newPassword: String)
    fun checkConflict(currentRaw: ByteArray): ConflictReport
    fun exportBytes(): ByteArray
    fun close()
}

interface VaultEngine {
    fun newVault(password: String): VaultSession
    fun openVault(raw: ByteArray, password: String, readOnly: Boolean): VaultSession
    fun generatePassword(
        length: Int,
        includeLower: Boolean,
        includeUpper: Boolean,
        includeDigits: Boolean,
        includeSymbols: Boolean,
    ): String
}
