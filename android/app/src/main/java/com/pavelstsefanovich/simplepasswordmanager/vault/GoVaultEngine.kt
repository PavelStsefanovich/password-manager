package com.pavelstsefanovich.simplepasswordmanager.vault

import com.pavelstsefanovich.simplepasswordmanager.model.ConflictReport
import com.pavelstsefanovich.simplepasswordmanager.model.JsonCodec
import com.pavelstsefanovich.simplepasswordmanager.model.SecretDetail
import com.pavelstsefanovich.simplepasswordmanager.model.SecretDraft
import com.pavelstsefanovich.simplepasswordmanager.model.SecretSummary
import com.pavelstsefanovich.simplepasswordmanager.model.VaultInfo
import com.pavelstsefanovich.spm.mobile.Mobile
import com.pavelstsefanovich.spm.mobile.Session

class GoVaultSession(private val session: Session) : VaultSession {
    override fun info(): VaultInfo = JsonCodec.parseVaultInfo(session.infoJSON())

    override fun isReadOnly(): Boolean = session.isReadOnly

    override fun setReadOnly(readOnly: Boolean) {
        session.setReadOnly(readOnly)
    }

    override fun listSecretSummaries(query: String): List<SecretSummary> {
        return JsonCodec.parseSecretSummaries(session.listSecretSummariesJSON(query))
    }

    override fun getSecret(id: Long): SecretDetail {
        return JsonCodec.parseSecretDetail(session.getSecretJSON(id))
    }

    override fun addSecret(draft: SecretDraft): SecretDetail {
        val json = JsonCodec.encodeSecretDraft(draft)
        return JsonCodec.parseSecretDetail(session.addSecretJSON(json))
    }

    override fun updateSecret(draft: SecretDraft): SecretDetail {
        val json = JsonCodec.encodeSecretDraft(draft)
        return JsonCodec.parseSecretDetail(session.updateSecretJSON(json))
    }

    override fun deleteSecret(id: Long) {
        session.deleteSecret(id)
    }

    override fun changePassword(newPassword: String) {
        session.changePassword(newPassword)
    }

    override fun checkConflict(currentRaw: ByteArray): ConflictReport {
        return JsonCodec.parseConflictReport(session.checkConflictJSON(currentRaw))
    }

    override fun exportBytes(): ByteArray = session.exportBytes()

    override fun close() {
        session.close()
    }
}

class GoVaultEngine : VaultEngine {
    override fun newVault(password: String): VaultSession {
        return GoVaultSession(Mobile.newVault(password))
    }

    override fun openVault(raw: ByteArray, password: String, readOnly: Boolean): VaultSession {
        return GoVaultSession(Mobile.openVault(raw, password, readOnly))
    }

    override fun generatePassword(
        length: Int,
        includeLower: Boolean,
        includeUpper: Boolean,
        includeDigits: Boolean,
        includeSymbols: Boolean,
    ): String {
        return Mobile.generatePassword(
            length.toLong(),
            includeLower,
            includeUpper,
            includeDigits,
            includeSymbols,
        )
    }
}
