package com.pavelstsefanovich.simplepasswordmanager.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.pavelstsefanovich.simplepasswordmanager.model.AppSettings
import com.pavelstsefanovich.simplepasswordmanager.model.ConflictReport
import com.pavelstsefanovich.simplepasswordmanager.model.SecretDetail
import com.pavelstsefanovich.simplepasswordmanager.model.SecretDraft
import com.pavelstsefanovich.simplepasswordmanager.model.SecretSummary
import com.pavelstsefanovich.simplepasswordmanager.model.ThemeMode
import com.pavelstsefanovich.simplepasswordmanager.model.VaultInfo
import com.pavelstsefanovich.simplepasswordmanager.model.VaultRef
import com.pavelstsefanovich.simplepasswordmanager.model.VaultSourceType
import com.pavelstsefanovich.simplepasswordmanager.security.BiometricCleaner
import com.pavelstsefanovich.simplepasswordmanager.security.ClipboardCopier
import com.pavelstsefanovich.simplepasswordmanager.storage.PreferencesStore
import com.pavelstsefanovich.simplepasswordmanager.storage.VaultStorage
import com.pavelstsefanovich.simplepasswordmanager.vault.VaultEngine
import com.pavelstsefanovich.simplepasswordmanager.vault.VaultSession
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class AppScreen {
    UNLOCK,
    LIST,
    SECRET_DETAIL,
    SETTINGS,
}

enum class SecretScreenMode {
    VIEW,
    EDIT,
    ADD,
}

sealed interface PendingMutation {
    data class AddSecret(val draft: SecretDraft) : PendingMutation
    data class UpdateSecret(val draft: SecretDraft) : PendingMutation
    data class DeleteSecret(val id: Long) : PendingMutation
    data class ChangePassword(val newPassword: String) : PendingMutation
}

data class VaultUiState(
    val screen: AppScreen = AppScreen.UNLOCK,
    val previousScreen: AppScreen = AppScreen.UNLOCK,
    val selectedVault: VaultRef? = null,
    val recentVaults: List<VaultRef> = emptyList(),
    val localVaults: List<VaultRef> = emptyList(),
    val vaultInfo: VaultInfo? = null,
    val secrets: List<SecretSummary> = emptyList(),
    val searchQuery: String = "",
    val secretMode: SecretScreenMode = SecretScreenMode.VIEW,
    val activeSecret: SecretDetail? = null,
    val secretDraft: SecretDraft = SecretDraft(),
    val settings: AppSettings = AppSettings(),
    val isBusy: Boolean = false,
    val errorMessage: String? = null,
    val statusMessage: String? = null,
    val biometricEnrolled: Boolean = false,
    val pendingConflict: ConflictReport? = null,
    val showCreateVaultDialog: Boolean = false,
    val showLocalVaultsDialog: Boolean = false,
    val showChangePasswordDialog: Boolean = false,
    val showDeleteVaultDialog: Boolean = false,
    val showAboutDialog: Boolean = false,
) {
    val isUnlocked: Boolean
        get() = vaultInfo != null
}

class VaultViewModel(
    private val engine: VaultEngine,
    private val storage: VaultStorage,
    private val prefs: PreferencesStore,
    private val clipboard: ClipboardCopier,
    private val biometricCleaner: BiometricCleaner,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) : ViewModel() {

    private var activeSession: VaultSession? = null
    private var lastSavedBytes: ByteArray? = null
    private var pendingMutation: PendingMutation? = null

    private val _uiState = MutableStateFlow(loadInitialState())
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    private fun loadInitialState(): VaultUiState {
        val settings = prefs.loadSettings()
        val lastVault = prefs.loadLastVault()
        val recents = prefs.loadRecentVaults()
        val locals = runCatching { storage.listLocalVaults() }.getOrDefault(emptyList())
        val bioEnrolled = lastVault?.let { biometricCleaner.isBiometricEnrolled(it.storageKey) } ?: false
        return VaultUiState(
            selectedVault = lastVault,
            recentVaults = recents,
            localVaults = locals,
            settings = settings,
            biometricEnrolled = bioEnrolled,
        )
    }

    fun isVaultUnlocked(): Boolean = activeSession != null

    fun currentSettings(): AppSettings = _uiState.value.settings

    fun clearStatus() {
        _uiState.update { it.copy(statusMessage = null) }
    }

    fun clearError() {
        _uiState.update { it.copy(errorMessage = null) }
    }

    fun selectVault(ref: VaultRef) {
        prefs.saveLastVault(ref)
        val recents = prefs.loadRecentVaults()
        val bio = biometricCleaner.isBiometricEnrolled(ref.storageKey)
        _uiState.update {
            it.copy(
                selectedVault = ref,
                recentVaults = recents,
                biometricEnrolled = bio,
                errorMessage = null,
            )
        }
    }

    fun refreshLocalVaults() {
        val locals = runCatching { storage.listLocalVaults() }.getOrDefault(emptyList())
        _uiState.update { it.copy(localVaults = locals) }
    }

    fun openLocalVaultsDialog() {
        refreshLocalVaults()
        _uiState.update { it.copy(showLocalVaultsDialog = true) }
    }

    fun dismissLocalVaultsDialog() {
        _uiState.update { it.copy(showLocalVaultsDialog = false) }
    }

    fun openCreateVaultDialog() {
        _uiState.update { it.copy(showCreateVaultDialog = true, errorMessage = null) }
    }

    fun dismissCreateVaultDialog() {
        _uiState.update { it.copy(showCreateVaultDialog = false, errorMessage = null) }
    }

    fun openAboutDialog() {
        _uiState.update { it.copy(showAboutDialog = true) }
    }

    fun dismissAboutDialog() {
        _uiState.update { it.copy(showAboutDialog = false) }
    }

    fun openDeleteVaultDialog() {
        _uiState.update { it.copy(showDeleteVaultDialog = true, errorMessage = null) }
    }

    fun dismissDeleteVaultDialog() {
        _uiState.update { it.copy(showDeleteVaultDialog = false, errorMessage = null) }
    }

    fun openSettings() {
        val current = _uiState.value.screen
        if (current != AppScreen.SETTINGS) {
            _uiState.update {
                it.copy(
                    previousScreen = current,
                    screen = AppScreen.SETTINGS,
                    errorMessage = null,
                )
            }
        }
    }

    fun closeSettings() {
        val backTo = if (activeSession != null) {
            if (_uiState.value.previousScreen == AppScreen.SECRET_DETAIL) AppScreen.SECRET_DETAIL else AppScreen.LIST
        } else {
            AppScreen.UNLOCK
        }
        _uiState.update { it.copy(screen = backTo, errorMessage = null) }
    }

    fun updateSettings(newSettings: AppSettings) {
        prefs.saveSettings(newSettings)
        _uiState.update {
            it.copy(
                settings = newSettings,
                statusMessage = "Settings saved",
            )
        }
    }

    fun cycleTheme(mode: ThemeMode) {
        val updated = _uiState.value.settings.copy(themeMode = mode)
        prefs.saveSettings(updated)
        _uiState.update {
            it.copy(
                settings = updated,
                statusMessage = "Theme: ${mode.name.lowercase().replaceFirstChar { c -> c.uppercase() }}",
            )
        }
    }

    fun unlockVault(password: String) {
        val ref = _uiState.value.selectedVault
        if (ref == null) {
            _uiState.update { it.copy(errorMessage = "Please select or create a vault file first.") }
            return
        }
        if (password.isEmpty()) {
            _uiState.update { it.copy(errorMessage = "Master password cannot be empty.") }
            return
        }

        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        viewModelScope.launch {
            try {
                val (raw, session, info, summaries) = withContext(workerDispatcher) {
                    val bytes = withContext(ioDispatcher) { storage.readBytes(ref) }
                    // Default every unlocked Android session to Read-Only mode.
                    val sess = engine.openVault(bytes, password, readOnly = true)
                    val vInfo = sess.info()
                    val list = sess.listSecretSummaries("")
                    Quad(bytes, sess, vInfo, list)
                }

                activeSession?.close()
                activeSession = session
                lastSavedBytes = raw
                prefs.saveLastVault(ref)

                _uiState.update {
                    it.copy(
                        screen = AppScreen.LIST,
                        selectedVault = ref,
                        recentVaults = prefs.loadRecentVaults(),
                        vaultInfo = info,
                        secrets = summaries,
                        searchQuery = "",
                        activeSecret = null,
                        secretDraft = SecretDraft(),
                        secretMode = SecretScreenMode.VIEW,
                        isBusy = false,
                        errorMessage = null,
                        biometricEnrolled = biometricCleaner.isBiometricEnrolled(ref.storageKey),
                        statusMessage = "Vault unlocked",
                    )
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        errorMessage = t.message ?: "Failed to unlock vault",
                    )
                }
            }
        }
    }

    fun createVault(ref: VaultRef, password: String) {
        if (password.isEmpty()) {
            _uiState.update { it.copy(errorMessage = "Master password cannot be empty.") }
            return
        }
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        viewModelScope.launch {
            try {
                val (raw, session, info) = withContext(workerDispatcher) {
                    val sess = engine.newVault(password)
                    val bytes = sess.exportBytes()
                    withContext(ioDispatcher) { storage.writeBytes(ref, bytes) }
                    // Immediately return to Read-Only mode after creating the vault.
                    sess.setReadOnly(true)
                    Triple(bytes, sess, sess.info())
                }

                activeSession?.close()
                activeSession = session
                lastSavedBytes = raw
                prefs.saveLastVault(ref)
                refreshLocalVaults()

                _uiState.update {
                    it.copy(
                        screen = AppScreen.LIST,
                        selectedVault = ref,
                        recentVaults = prefs.loadRecentVaults(),
                        vaultInfo = info,
                        secrets = emptyList(),
                        searchQuery = "",
                        showCreateVaultDialog = false,
                        isBusy = false,
                        errorMessage = null,
                        biometricEnrolled = biometricCleaner.isBiometricEnrolled(ref.storageKey),
                        statusMessage = "New vault created",
                    )
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        errorMessage = t.message ?: "Failed to create vault",
                    )
                }
            }
        }
    }

    fun verifyMasterPasswordForBiometrics(
        password: String,
        onVerified: (VaultRef) -> Unit,
    ) {
        val ref = _uiState.value.selectedVault ?: return
        val bytes = lastSavedBytes
        if (bytes == null || password.isEmpty()) {
            _uiState.update { it.copy(errorMessage = "Enter your current master password.") }
            return
        }
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        viewModelScope.launch {
            try {
                withContext(workerDispatcher) {
                    val check = engine.openVault(bytes, password, readOnly = true)
                    check.close()
                }
                _uiState.update { it.copy(isBusy = false) }
                onVerified(ref)
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        errorMessage = t.message ?: "Incorrect master password",
                    )
                }
            }
        }
    }

    fun onBiometricEnrollmentChanged(enabled: Boolean, message: String? = null) {
        val ref = _uiState.value.selectedVault
        if (!enabled && ref != null) {
            biometricCleaner.clearBiometric(ref.storageKey)
        }
        val enrolled = ref?.let { biometricCleaner.isBiometricEnrolled(it.storageKey) } ?: false
        _uiState.update {
            it.copy(
                biometricEnrolled = enrolled,
                statusMessage = message ?: if (enrolled) "Biometric unlock enabled" else "Biometric unlock disabled",
            )
        }
    }

    fun updateSearchQuery(query: String) {
        val session = activeSession ?: return
        val list = runCatching { session.listSecretSummaries(query) }.getOrDefault(emptyList())
        _uiState.update { it.copy(searchQuery = query, secrets = list) }
    }

    fun openSecretView(id: Long) {
        val session = activeSession ?: return
        session.setReadOnly(true)
        runCatching { session.getSecret(id) }
            .onSuccess { detail ->
                _uiState.update {
                    it.copy(
                        screen = AppScreen.SECRET_DETAIL,
                        secretMode = SecretScreenMode.VIEW,
                        activeSecret = detail,
                        secretDraft = SecretDraft(
                            id = detail.id,
                            name = detail.name,
                            identity = detail.identity,
                            secret = detail.secret,
                            url = detail.url,
                            notes = detail.notes,
                        ),
                        vaultInfo = runCatching { session.info() }.getOrNull(),
                        errorMessage = null,
                    )
                }
            }
            .onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message ?: "Failed to load secret") }
            }
    }

    fun enterAddSecretMode() {
        val session = activeSession ?: return
        val ref = _uiState.value.selectedVault ?: return
        if (!ref.isWritable) {
            _uiState.update { it.copy(statusMessage = "This file was opened with read-only storage permission.") }
            return
        }
        session.setReadOnly(false)
        _uiState.update {
            it.copy(
                screen = AppScreen.SECRET_DETAIL,
                secretMode = SecretScreenMode.ADD,
                activeSecret = null,
                secretDraft = SecretDraft(),
                vaultInfo = runCatching { session.info() }.getOrNull(),
                errorMessage = null,
            )
        }
    }

    fun enterEditSecretMode() {
        val session = activeSession ?: return
        val ref = _uiState.value.selectedVault ?: return
        val detail = _uiState.value.activeSecret ?: return
        if (!ref.isWritable) {
            _uiState.update { it.copy(statusMessage = "This file was opened with read-only storage permission.") }
            return
        }
        session.setReadOnly(false)
        _uiState.update {
            it.copy(
                secretMode = SecretScreenMode.EDIT,
                secretDraft = SecretDraft(
                    id = detail.id,
                    name = detail.name,
                    identity = detail.identity,
                    secret = detail.secret,
                    url = detail.url,
                    notes = detail.notes,
                ),
                vaultInfo = runCatching { session.info() }.getOrNull(),
                errorMessage = null,
            )
        }
    }

    fun exitSecretDetail() {
        val session = activeSession
        if (_uiState.value.secretMode == SecretScreenMode.EDIT && _uiState.value.activeSecret != null) {
            // Cancel Edit -> return to View mode and re-lock Read-Only immediately.
            session?.setReadOnly(true)
            val detail = _uiState.value.activeSecret!!
            _uiState.update {
                it.copy(
                    secretMode = SecretScreenMode.VIEW,
                    secretDraft = SecretDraft(
                        id = detail.id,
                        name = detail.name,
                        identity = detail.identity,
                        secret = detail.secret,
                        url = detail.url,
                        notes = detail.notes,
                    ),
                    vaultInfo = session?.let { s -> runCatching { s.info() }.getOrNull() },
                    errorMessage = null,
                )
            }
            return
        }

        session?.setReadOnly(true)
        _uiState.update {
            it.copy(
                screen = AppScreen.LIST,
                secretMode = SecretScreenMode.VIEW,
                activeSecret = null,
                secretDraft = SecretDraft(),
                vaultInfo = session?.let { s -> runCatching { s.info() }.getOrNull() },
                errorMessage = null,
            )
        }
    }

    fun updateDraft(draft: SecretDraft) {
        _uiState.update { it.copy(secretDraft = draft, errorMessage = null) }
    }

    fun generatePasswordForDraft(
        length: Int,
        includeLower: Boolean,
        includeUpper: Boolean,
        includeDigits: Boolean,
        includeSymbols: Boolean,
    ) {
        viewModelScope.launch {
            try {
                val generated = withContext(workerDispatcher) {
                    engine.generatePassword(
                        length = length,
                        includeLower = includeLower,
                        includeUpper = includeUpper,
                        includeDigits = includeDigits,
                        includeSymbols = includeSymbols,
                    )
                }
                _uiState.update {
                    it.copy(
                        secretDraft = it.secretDraft.copy(secret = generated),
                        errorMessage = null,
                    )
                }
            } catch (t: Throwable) {
                _uiState.update { it.copy(errorMessage = t.message ?: "Failed to generate password") }
            }
        }
    }

    fun saveSecretDraft() {
        val draft = _uiState.value.secretDraft
        if (draft.name.trim().isEmpty()) {
            _uiState.update { it.copy(errorMessage = "Secret name is required.") }
            return
        }
        if (draft.secret.trim().isEmpty()) {
            _uiState.update { it.copy(errorMessage = "Secret value is required.") }
            return
        }

        val mutation = if (_uiState.value.secretMode == SecretScreenMode.EDIT) {
            PendingMutation.UpdateSecret(draft)
        } else {
            PendingMutation.AddSecret(draft)
        }
        commitMutation(mutation, force = false)
    }

    fun deleteActiveSecret() {
        val detail = _uiState.value.activeSecret ?: return
        commitMutation(PendingMutation.DeleteSecret(detail.id), force = false)
    }

    fun openChangePasswordDialog() {
        val session = activeSession ?: return
        val ref = _uiState.value.selectedVault ?: return
        if (!ref.isWritable) {
            _uiState.update { it.copy(statusMessage = "This file was opened with read-only storage permission.") }
            return
        }
        session.setReadOnly(false)
        _uiState.update {
            it.copy(
                showChangePasswordDialog = true,
                vaultInfo = runCatching { session.info() }.getOrNull(),
                errorMessage = null,
            )
        }
    }

    fun dismissChangePasswordDialog() {
        activeSession?.setReadOnly(true)
        _uiState.update {
            it.copy(
                showChangePasswordDialog = false,
                vaultInfo = activeSession?.let { s -> runCatching { s.info() }.getOrNull() },
                errorMessage = null,
            )
        }
    }

    fun submitChangePassword(newPassword: String, confirmPassword: String) {
        if (newPassword.isEmpty()) {
            _uiState.update { it.copy(errorMessage = "Master password cannot be empty.") }
            return
        }
        if (newPassword != confirmPassword) {
            _uiState.update { it.copy(errorMessage = "Passwords do not match.") }
            return
        }
        commitMutation(PendingMutation.ChangePassword(newPassword), force = false)
    }

    fun cancelPendingConflict() {
        pendingMutation = null
        activeSession?.setReadOnly(true)
        _uiState.update {
            it.copy(
                pendingConflict = null,
                showChangePasswordDialog = false,
                vaultInfo = activeSession?.let { s -> runCatching { s.info() }.getOrNull() },
                statusMessage = "Save cancelled to preserve external vault changes",
            )
        }
    }

    fun forcePendingConflict() {
        val mutation = pendingMutation ?: return
        _uiState.update { it.copy(pendingConflict = null) }
        commitMutation(mutation, force = true)
    }

    private fun commitMutation(mutation: PendingMutation, force: Boolean) {
        val session = activeSession ?: return
        val ref = _uiState.value.selectedVault ?: return

        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        viewModelScope.launch {
            // Step 1: Check for external modifications BEFORE mutating in-memory session state.
            if (!force) {
                val conflictResult = runCatching {
                    withContext(workerDispatcher) {
                        val currentRaw = withContext(ioDispatcher) { storage.readBytes(ref) }
                        session.checkConflict(currentRaw)
                    }
                }
                conflictResult.onFailure { err ->
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            errorMessage = "Unable to check vault sync state: ${err.message ?: "I/O error"}",
                        )
                    }
                    return@launch
                }
                val report = conflictResult.getOrThrow()
                if (report.hasConflict) {
                    pendingMutation = mutation
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            pendingConflict = report,
                        )
                    }
                    return@launch
                }
            }

            // Step 2: Mutate session and encrypt bytes.
            val encodedOutcome = runCatching {
                withContext(workerDispatcher) {
                    session.setReadOnly(false)
                    when (mutation) {
                        is PendingMutation.AddSecret -> session.addSecret(mutation.draft)
                        is PendingMutation.UpdateSecret -> session.updateSecret(mutation.draft)
                        is PendingMutation.DeleteSecret -> session.deleteSecret(mutation.id)
                        is PendingMutation.ChangePassword -> session.changePassword(mutation.newPassword)
                    }
                    val bytes = session.exportBytes()
                    bytes
                }
            }

            val newBytes = encodedOutcome.getOrElse { err ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        errorMessage = err.message ?: "Failed to update vault",
                    )
                }
                return@launch
            }

            // Step 3: Persist encrypted bytes to SAF or local storage.
            val writeResult = runCatching {
                withContext(ioDispatcher) { storage.writeBytes(ref, newBytes) }
            }

            if (writeResult.isFailure) {
                val writeErr = writeResult.exceptionOrNull()
                lockVaultInternal(
                    status = null,
                    error = "Failed to save vault to storage (${writeErr?.message ?: "I/O error"}). Vault locked to prevent out-of-sync changes.",
                )
                return@launch
            }

            // Step 4: Return immediately to Read-Only mode and refresh UI.
            lastSavedBytes = newBytes
            pendingMutation = null
            session.setReadOnly(true)

            if (mutation is PendingMutation.ChangePassword) {
                biometricCleaner.clearBiometric(ref.storageKey)
            }

            val updatedInfo = runCatching { session.info() }.getOrNull()
            val updatedList = runCatching { session.listSecretSummaries(_uiState.value.searchQuery) }
                .getOrDefault(emptyList())

            val status = when (mutation) {
                is PendingMutation.AddSecret -> "Secret added"
                is PendingMutation.UpdateSecret -> "Secret updated"
                is PendingMutation.DeleteSecret -> "Secret deleted"
                is PendingMutation.ChangePassword -> "Master password updated"
            }

            _uiState.update {
                it.copy(
                    screen = AppScreen.LIST,
                    secretMode = SecretScreenMode.VIEW,
                    activeSecret = null,
                    secretDraft = SecretDraft(),
                    showChangePasswordDialog = false,
                    pendingConflict = null,
                    vaultInfo = updatedInfo,
                    secrets = updatedList,
                    biometricEnrolled = biometricCleaner.isBiometricEnrolled(ref.storageKey),
                    isBusy = false,
                    errorMessage = null,
                    statusMessage = status,
                )
            }
        }
    }

    fun copyField(label: String, value: String, isSensitive: Boolean) {
        val clearSec = _uiState.value.settings.clipboardClearSec
        clipboard.copy(
            label = label,
            text = value,
            isSensitive = isSensitive,
            clearAfterSeconds = clearSec,
        )
        val msg = if (isSensitive) {
            "$label copied (clears in ${clearSec}s)"
        } else {
            "$label copied"
        }
        _uiState.update { it.copy(statusMessage = msg) }
    }

    fun forgetOrDeleteSelectedVault(confirmWord: String) {
        val ref = _uiState.value.selectedVault ?: return
        if (ref.type == VaultSourceType.LOCAL && confirmWord != "DELETE") {
            _uiState.update { it.copy(errorMessage = "Type exact word DELETE to confirm.") }
            return
        }

        viewModelScope.launch {
            try {
                withContext(ioDispatcher) {
                    if (ref.type == VaultSourceType.LOCAL) {
                        storage.deleteLocalVault(ref)
                    } else {
                        storage.releaseSafPermission(ref.uriOrPath)
                    }
                }
                biometricCleaner.clearBiometric(ref.storageKey)
                prefs.removeRecentVault(ref)
                refreshLocalVaults()
                val nextSelected = prefs.loadLastVault()
                lockVaultInternal(
                    status = if (ref.type == VaultSourceType.LOCAL) "Vault deleted" else "Vault removed from app",
                    error = null,
                    overrideSelected = nextSelected,
                )
            } catch (t: Throwable) {
                _uiState.update { it.copy(errorMessage = t.message ?: "Failed to remove vault") }
            }
        }
    }

    fun lockVault(reason: String = "Vault locked") {
        lockVaultInternal(status = reason, error = null)
    }

    private fun lockVaultInternal(
        status: String?,
        error: String?,
        overrideSelected: VaultRef? = _uiState.value.selectedVault,
    ) {
        activeSession?.close()
        activeSession = null
        lastSavedBytes = null
        pendingMutation = null
        clipboard.clearIfPending()

        val nextSelected = overrideSelected
        val bio = nextSelected?.let { biometricCleaner.isBiometricEnrolled(it.storageKey) } ?: false

        _uiState.update {
            it.copy(
                screen = AppScreen.UNLOCK,
                previousScreen = AppScreen.UNLOCK,
                selectedVault = nextSelected,
                recentVaults = prefs.loadRecentVaults(),
                vaultInfo = null,
                secrets = emptyList(),
                searchQuery = "",
                secretMode = SecretScreenMode.VIEW,
                activeSecret = null,
                secretDraft = SecretDraft(),
                pendingConflict = null,
                showCreateVaultDialog = false,
                showLocalVaultsDialog = false,
                showChangePasswordDialog = false,
                showDeleteVaultDialog = false,
                isBusy = false,
                biometricEnrolled = bio,
                statusMessage = status,
                errorMessage = error,
            )
        }
    }

    override fun onCleared() {
        activeSession?.close()
        activeSession = null
        lastSavedBytes = null
        super.onCleared()
    }

    private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
}
