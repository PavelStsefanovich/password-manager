package com.pavelstsefanovich.simplepasswordmanager

import com.pavelstsefanovich.simplepasswordmanager.model.AppSettings
import com.pavelstsefanovich.simplepasswordmanager.model.ConflictReport
import com.pavelstsefanovich.simplepasswordmanager.model.SecretDetail
import com.pavelstsefanovich.simplepasswordmanager.model.SecretDraft
import com.pavelstsefanovich.simplepasswordmanager.model.SecretSummary
import com.pavelstsefanovich.simplepasswordmanager.model.VaultInfo
import com.pavelstsefanovich.simplepasswordmanager.model.VaultRef
import com.pavelstsefanovich.simplepasswordmanager.model.VaultSourceType
import com.pavelstsefanovich.simplepasswordmanager.security.BiometricCleaner
import com.pavelstsefanovich.simplepasswordmanager.security.ClipboardCopier
import com.pavelstsefanovich.simplepasswordmanager.storage.EncryptedSecretBlob
import com.pavelstsefanovich.simplepasswordmanager.storage.PreferencesStore
import com.pavelstsefanovich.simplepasswordmanager.storage.VaultStorage
import com.pavelstsefanovich.simplepasswordmanager.ui.AppScreen
import com.pavelstsefanovich.simplepasswordmanager.ui.SecretScreenMode
import com.pavelstsefanovich.simplepasswordmanager.ui.VaultViewModel
import com.pavelstsefanovich.simplepasswordmanager.vault.VaultEngine
import com.pavelstsefanovich.simplepasswordmanager.vault.VaultSession
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class VaultViewModelTest {

    @Before
    fun setUp() {
        Dispatchers.setMain(Dispatchers.Unconfined)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private class FakeSession(
        initialReadOnly: Boolean,
        initialSecrets: MutableList<SecretDetail> = mutableListOf(),
    ) : VaultSession {
        private var readOnlyState: Boolean = initialReadOnly
        var revision: Long = 1L
        var closed: Boolean = false
        var externalConflictNext: Boolean = false
        val secrets: MutableList<SecretDetail> = initialSecrets
        private var nextId: Long = (initialSecrets.maxOfOrNull { it.id } ?: 0L) + 1L

        override fun info(): VaultInfo = VaultInfo(
            formatVersion = 1,
            schemaVersion = 1,
            revision = revision,
            secretCount = secrets.size,
            createdAt = "2026-12-04T00:00:00Z",
            updatedAt = "2026-12-04T00:00:00Z",
            readOnly = readOnlyState,
            kdfMemoryKiB = 65536L,
            kdfIterations = 3L,
            kdfParallelism = 4,
        )

        override fun isReadOnly(): Boolean = readOnlyState

        override fun setReadOnly(readOnly: Boolean) {
            this.readOnlyState = readOnly
        }

        override fun listSecretSummaries(query: String): List<SecretSummary> {
            return secrets
                .filter { query.isBlank() || it.name.contains(query, ignoreCase = true) }
                .map { SecretSummary(it.id, it.name, it.identity, it.url, it.createdAt, it.updatedAt) }
        }

        override fun getSecret(id: Long): SecretDetail =
            secrets.first { it.id == id }

        override fun addSecret(draft: SecretDraft): SecretDetail {
            check(!readOnlyState) { "vault is read-only" }
            val created = SecretDetail(
                id = nextId++,
                name = draft.name,
                identity = draft.identity,
                secret = draft.secret,
                url = draft.url,
                notes = draft.notes,
                createdAt = "2026-12-04T00:00:00Z",
                updatedAt = "2026-12-04T00:00:00Z",
            )
            secrets.add(created)
            revision++
            return created
        }

        override fun updateSecret(draft: SecretDraft): SecretDetail {
            check(!readOnlyState) { "vault is read-only" }
            val idx = secrets.indexOfFirst { it.id == draft.id }
            val updated = secrets[idx].copy(
                name = draft.name,
                identity = draft.identity,
                secret = draft.secret,
                url = draft.url,
                notes = draft.notes,
            )
            secrets[idx] = updated
            revision++
            return updated
        }

        override fun deleteSecret(id: Long) {
            check(!readOnlyState) { "vault is read-only" }
            secrets.removeAll { it.id == id }
            revision++
        }

        override fun changePassword(newPassword: String) {
            check(!readOnlyState) { "vault is read-only" }
            revision++
        }

        override fun checkConflict(currentRaw: ByteArray): ConflictReport {
            return if (externalConflictNext) {
                ConflictReport(
                    hasConflict = true,
                    openedRevision = revision,
                    remoteRevision = revision + 1,
                    remoteUpdated = "2026-12-04T22:00:00Z",
                    detailsKnown = true,
                    message = "vault was modified externally",
                )
            } else {
                ConflictReport(false, revision, revision, "", false, "")
            }
        }

        override fun exportBytes(): ByteArray = "rev:$revision".toByteArray()

        override fun close() {
            closed = true
            readOnlyState = true
        }
    }

    private class FakeEngine(private val sessionFactory: (Boolean) -> FakeSession) : VaultEngine {
        var lastSession: FakeSession? = null

        override fun newVault(password: String): VaultSession {
            return sessionFactory(false).also { lastSession = it }
        }

        override fun openVault(raw: ByteArray, password: String, readOnly: Boolean): VaultSession {
            return sessionFactory(readOnly).also { lastSession = it }
        }

        override fun generatePassword(
            length: Int,
            includeLower: Boolean,
            includeUpper: Boolean,
            includeDigits: Boolean,
            includeSymbols: Boolean,
        ): String = "G3nerated#Pass123456".take(length)
    }

    private class FakeStorage : VaultStorage {
        val files = mutableMapOf<String, ByteArray>()

        override fun readBytes(ref: VaultRef): ByteArray = files[ref.uriOrPath] ?: ByteArray(0)

        override fun writeBytes(ref: VaultRef, data: ByteArray) {
            files[ref.uriOrPath] = data
        }

        override fun listLocalVaults(): List<VaultRef> = emptyList()

        override fun createLocalVaultRef(fileName: String): VaultRef =
            VaultRef(VaultSourceType.LOCAL, "/tmp/$fileName", fileName, true)

        override fun deleteLocalVault(ref: VaultRef) {
            files.remove(ref.uriOrPath)
        }

        override fun releaseSafPermission(uriString: String) = Unit
    }

    private class FakePrefs : PreferencesStore {
        private var settings = AppSettings()
        private var lastVault: VaultRef? = null
        private val recents = mutableListOf<VaultRef>()
        private val bio = mutableMapOf<String, EncryptedSecretBlob>()

        override fun loadSettings(): AppSettings = settings
        override fun saveSettings(settings: AppSettings) { this.settings = settings }
        override fun loadLastVault(): VaultRef? = lastVault
        override fun saveLastVault(ref: VaultRef?) {
            lastVault = ref
            if (ref != null) {
                recents.removeAll { it.storageKey == ref.storageKey }
                recents.add(0, ref)
            }
        }
        override fun loadRecentVaults(): List<VaultRef> = recents.toList()
        override fun removeRecentVault(ref: VaultRef) { recents.removeAll { it.storageKey == ref.storageKey } }
        override fun hasBiometricBlob(vaultKey: String): Boolean = bio.containsKey(vaultKey)
        override fun loadBiometricBlob(vaultKey: String): EncryptedSecretBlob? = bio[vaultKey]
        override fun saveBiometricBlob(vaultKey: String, blob: EncryptedSecretBlob) { bio[vaultKey] = blob }
        override fun clearBiometricBlob(vaultKey: String) { bio.remove(vaultKey) }
    }

    private class FakeClipboard : ClipboardCopier {
        var cleared = false
        override fun copy(label: String, text: String, isSensitive: Boolean, clearAfterSeconds: Int) = Unit
        override fun clearIfPending() { cleared = true }
    }

    private class FakeBiometricCleaner : BiometricCleaner {
        val clearedKeys = mutableListOf<String>()
        override fun isBiometricEnrolled(vaultKey: String): Boolean = false
        override fun clearBiometric(vaultKey: String) { clearedKeys.add(vaultKey) }
    }

    @Test
    fun readOnlyDefaultsOnUnlock_switchesOffOnlyOnEdit_andReLocksOnCancelAndSave() {
        val ref = VaultRef(VaultSourceType.SAF, "content://drive/personal.spmv", "personal.spmv", true)
        val storage = FakeStorage().apply { files[ref.uriOrPath] = "init".toByteArray() }
        val engine = FakeEngine { ro ->
            FakeSession(
                initialReadOnly = ro,
                initialSecrets = mutableListOf(
                    SecretDetail(1L, "GitHub", "me@example.com", "pw", "https://github.com", "", "", ""),
                ),
            )
        }
        val vm = VaultViewModel(
            engine = engine,
            storage = storage,
            prefs = FakePrefs(),
            clipboard = FakeClipboard(),
            biometricCleaner = FakeBiometricCleaner(),
            ioDispatcher = Dispatchers.Unconfined,
            workerDispatcher = Dispatchers.Unconfined,
        )

        vm.selectVault(ref)
        vm.unlockVault("master-pw")

        val session = engine.lastSession!!
        assertEquals(AppScreen.LIST, vm.uiState.value.screen)
        assertTrue(session.isReadOnly())

        // Opening View Secret must remain Read-Only.
        vm.openSecretView(1L)
        assertEquals(SecretScreenMode.VIEW, vm.uiState.value.secretMode)
        assertTrue(session.isReadOnly())

        // Switching to Edit inside View screen unlocks Read-Only.
        vm.enterEditSecretMode()
        assertEquals(SecretScreenMode.EDIT, vm.uiState.value.secretMode)
        assertFalse(session.isReadOnly())

        // Cancelling Edit returns to View and immediately re-locks Read-Only.
        vm.exitSecretDetail()
        assertEquals(SecretScreenMode.VIEW, vm.uiState.value.secretMode)
        assertTrue(session.isReadOnly())

        // Re-entering Edit and saving updates the secret and returns to Read-Only.
        vm.enterEditSecretMode()
        assertFalse(session.isReadOnly())
        vm.updateDraft(vm.uiState.value.secretDraft.copy(name = "GitHub Work"))
        vm.saveSecretDraft()

        assertEquals(AppScreen.LIST, vm.uiState.value.screen)
        assertTrue(session.isReadOnly())
        assertEquals("GitHub Work", vm.uiState.value.secrets.first().name)
    }

    @Test
    fun syncConflictDetectedBeforeMutation_cancelPreservesState_forceOverwrites() {
        val ref = VaultRef(VaultSourceType.SAF, "content://drive/personal.spmv", "personal.spmv", true)
        val storage = FakeStorage().apply { files[ref.uriOrPath] = "init".toByteArray() }
        val engine = FakeEngine { ro -> FakeSession(initialReadOnly = ro) }
        val vm = VaultViewModel(
            engine = engine,
            storage = storage,
            prefs = FakePrefs(),
            clipboard = FakeClipboard(),
            biometricCleaner = FakeBiometricCleaner(),
            ioDispatcher = Dispatchers.Unconfined,
            workerDispatcher = Dispatchers.Unconfined,
        )

        vm.selectVault(ref)
        vm.unlockVault("master-pw")
        val session = engine.lastSession!!
        session.externalConflictNext = true

        vm.enterAddSecretMode()
        vm.updateDraft(SecretDraft(name = "Proton", secret = "p-secret"))
        vm.saveSecretDraft()

        // Conflict dialog triggered BEFORE mutating the Go session.
        assertNotNull(vm.uiState.value.pendingConflict)
        assertEquals(0, session.secrets.size)

        // Cancel returns session to Read-Only and keeps session clean.
        vm.cancelPendingConflict()
        assertNull(vm.uiState.value.pendingConflict)
        assertTrue(session.isReadOnly())
        assertEquals(0, session.secrets.size)

        // Retry with Force Overwrite succeeds and returns to Read-Only.
        vm.enterAddSecretMode()
        vm.updateDraft(SecretDraft(name = "Proton", secret = "p-secret"))
        vm.saveSecretDraft()
        assertNotNull(vm.uiState.value.pendingConflict)

        vm.forcePendingConflict()
        assertNull(vm.uiState.value.pendingConflict)
        assertEquals(1, session.secrets.size)
        assertTrue(session.isReadOnly())
    }

    @Test
    fun statusMessagesOnlyShowForCriticalActions_andSettingsRequiresUnlock() {
        val ref = VaultRef(VaultSourceType.SAF, "content://drive/personal.spmv", "personal.spmv", true)
        val storage = FakeStorage().apply { files[ref.uriOrPath] = "init".toByteArray() }
        val engine = FakeEngine { ro -> FakeSession(initialReadOnly = ro) }
        val vm = VaultViewModel(
            engine = engine,
            storage = storage,
            prefs = FakePrefs(),
            clipboard = FakeClipboard(),
            biometricCleaner = FakeBiometricCleaner(),
            ioDispatcher = Dispatchers.Unconfined,
            workerDispatcher = Dispatchers.Unconfined,
        )

        // Settings cannot open before login.
        vm.openSettings()
        assertEquals(AppScreen.UNLOCK, vm.uiState.value.screen)

        // Unlock, theme change, settings save, copy, and manual lock are non-critical (no status popup).
        vm.selectVault(ref)
        vm.unlockVault("master-pw")
        assertNull(vm.uiState.value.statusMessage)

        vm.openSettings()
        assertEquals(AppScreen.SETTINGS, vm.uiState.value.screen)
        vm.updateSettings(vm.uiState.value.settings.copy(clipboardClearSec = 15))
        assertNull(vm.uiState.value.statusMessage)
        vm.closeSettings()

        vm.cycleTheme(com.pavelstsefanovich.simplepasswordmanager.model.ThemeMode.DARK)
        assertNull(vm.uiState.value.statusMessage)

        vm.copyField("Secret", "pw", true)
        assertEquals("Secret copied (clears in 15s)", vm.uiState.value.statusMessage)
        vm.clearStatus()

        vm.copyField("Identity", "me", false)
        assertEquals("Identity copied", vm.uiState.value.statusMessage)
        vm.clearStatus()

        // Critical save triggers statusMessage.
        vm.enterAddSecretMode()
        vm.updateDraft(SecretDraft(name = "GitLab", secret = "gl-secret"))
        vm.saveSecretDraft()
        assertEquals("Secret added", vm.uiState.value.statusMessage)
        vm.clearStatus()

        vm.lockVault()
        assertEquals(AppScreen.UNLOCK, vm.uiState.value.screen)
        assertNull(vm.uiState.value.statusMessage)
    }
}
