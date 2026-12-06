package com.pavelstsefanovich.simplepasswordmanager

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import com.pavelstsefanovich.simplepasswordmanager.model.VaultRef
import com.pavelstsefanovich.simplepasswordmanager.security.AutoLockController
import com.pavelstsefanovich.simplepasswordmanager.security.BiometricCapability
import com.pavelstsefanovich.simplepasswordmanager.security.BiometricVaultAuth
import com.pavelstsefanovich.simplepasswordmanager.security.SecureClipboardManager
import com.pavelstsefanovich.simplepasswordmanager.storage.AndroidVaultStorageManager
import com.pavelstsefanovich.simplepasswordmanager.storage.AppPreferences
import com.pavelstsefanovich.simplepasswordmanager.ui.AppScreen
import com.pavelstsefanovich.simplepasswordmanager.ui.VaultViewModel
import com.pavelstsefanovich.simplepasswordmanager.ui.screens.AboutDialog
import com.pavelstsefanovich.simplepasswordmanager.ui.screens.ChangePasswordDialog
import com.pavelstsefanovich.simplepasswordmanager.ui.screens.CreateVaultDialog
import com.pavelstsefanovich.simplepasswordmanager.ui.screens.DeleteOrForgetVaultDialog
import com.pavelstsefanovich.simplepasswordmanager.ui.screens.LocalVaultsDialog
import com.pavelstsefanovich.simplepasswordmanager.ui.screens.SecretDetailScreen
import com.pavelstsefanovich.simplepasswordmanager.ui.screens.SettingsScreen
import com.pavelstsefanovich.simplepasswordmanager.ui.screens.SyncConflictDialog
import com.pavelstsefanovich.simplepasswordmanager.ui.screens.UnlockScreen
import com.pavelstsefanovich.simplepasswordmanager.ui.screens.VaultListScreen
import com.pavelstsefanovich.simplepasswordmanager.ui.theme.SimplePasswordManagerTheme
import com.pavelstsefanovich.simplepasswordmanager.vault.GoVaultEngine

class MainActivity : FragmentActivity() {

    private lateinit var storageManager: AndroidVaultStorageManager
    private lateinit var prefs: AppPreferences
    private lateinit var clipboardManager: SecureClipboardManager
    private lateinit var biometricAuth: BiometricVaultAuth
    private lateinit var viewModel: VaultViewModel
    private lateinit var autoLockController: AutoLockController

    private var pendingSafCreateRef by mutableStateOf<VaultRef?>(null)

    private val openSafDocumentLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
            if (uri != null) {
                val ref = storageManager.importSafUri(uri, requireWrite = false)
                viewModel.selectVault(ref)
            }
        }

    private val createSafDocumentLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri: Uri? ->
            if (uri != null) {
                pendingSafCreateRef = storageManager.importSafUri(uri, requireWrite = true)
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Prevent screenshots, screen recording, and Android recents thumbnails.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )

        storageManager = AndroidVaultStorageManager(applicationContext)
        prefs = AppPreferences(applicationContext)
        clipboardManager = SecureClipboardManager(applicationContext)
        biometricAuth = BiometricVaultAuth(applicationContext, prefs)

        val factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                return VaultViewModel(
                    engine = GoVaultEngine(),
                    storage = storageManager,
                    prefs = prefs,
                    clipboard = clipboardManager,
                    biometricCleaner = biometricAuth,
                ) as T
            }
        }
        viewModel = ViewModelProvider(this, factory)[VaultViewModel::class.java]

        autoLockController = AutoLockController(
            isUnlocked = { viewModel.isVaultUnlocked() },
            foregroundTimeoutSecProvider = { viewModel.currentSettings().foregroundTimeoutSec },
            backgroundGraceSecProvider = { viewModel.currentSettings().backgroundGraceSec },
            onAutoLock = { viewModel.lockVault() },
        )
        ProcessLifecycleOwner.get().lifecycle.addObserver(autoLockController)
        autoLockController.startMonitoring()

        setContent {
            val state by viewModel.uiState.collectAsState()
            val snackbarHostState = remember { SnackbarHostState() }
            val bioCapability = remember(state.screen) { biometricAuth.checkCapability() }

            LaunchedEffect(state.statusMessage) {
                val msg = state.statusMessage
                if (msg != null) {
                    snackbarHostState.currentSnackbarData?.dismiss()
                    val dismissJob = launch {
                        delay(2000L)
                        snackbarHostState.currentSnackbarData?.dismiss()
                    }
                    try {
                        snackbarHostState.showSnackbar(
                            message = msg,
                            duration = SnackbarDuration.Short,
                        )
                    } finally {
                        dismissJob.cancel()
                        viewModel.clearStatus()
                    }
                }
            }

            SimplePasswordManagerTheme(themeMode = state.settings.themeMode) {
                Scaffold(
                    snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
                ) { innerPadding ->
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding),
                    ) {
                        when (state.screen) {
                            AppScreen.UNLOCK -> UnlockScreen(
                                state = state,
                                biometricAvailable = bioCapability == BiometricCapability.AVAILABLE,
                                onUnlock = { pw ->
                                    val selected = state.selectedVault
                                    if (selected != null) {
                                        viewModel.selectVault(storageManager.refreshSafPermissions(selected))
                                    }
                                    viewModel.unlockVault(pw)
                                },
                                onBiometricUnlock = {
                                    val ref = state.selectedVault ?: return@UnlockScreen
                                    biometricAuth.unlockWithBiometric(
                                        activity = this@MainActivity,
                                        vaultKey = ref.storageKey,
                                        vaultDisplayName = ref.displayName,
                                        onPasswordUnlocked = { pw ->
                                            viewModel.selectVault(storageManager.refreshSafPermissions(ref))
                                            viewModel.unlockVault(pw)
                                        },
                                        onError = { err ->
                                            viewModel.onBiometricEnrollmentChanged(
                                                enabled = biometricAuth.isBiometricEnrolled(ref.storageKey),
                                                message = err,
                                            )
                                        },
                                    )
                                },
                                onPickSafVault = {
                                    openSafDocumentLauncher.launch(arrayOf("*/*"))
                                },
                                onOpenLocalVaults = { viewModel.openLocalVaultsDialog() },
                                onOpenCreateVault = {
                                    pendingSafCreateRef = null
                                    viewModel.openCreateVaultDialog()
                                },
                                onSelectRecent = { ref ->
                                    viewModel.selectVault(storageManager.refreshSafPermissions(ref))
                                },
                                onOpenAbout = { viewModel.openAboutDialog() },
                            )

                            AppScreen.LIST -> VaultListScreen(
                                state = state,
                                onSearchChange = { q -> viewModel.updateSearchQuery(q) },
                                onOpenSecret = { id -> viewModel.openSecretView(id) },
                                onAddSecret = { viewModel.enterAddSecretMode() },
                                onLockVault = { viewModel.lockVault() },
                                onChangePassword = { viewModel.openChangePasswordDialog() },
                                onDeleteOrForgetVault = { viewModel.openDeleteVaultDialog() },
                                onCycleTheme = { mode -> viewModel.cycleTheme(mode) },
                                onOpenSettings = { viewModel.openSettings() },
                                onOpenAbout = { viewModel.openAboutDialog() },
                            )

                            AppScreen.SECRET_DETAIL -> SecretDetailScreen(
                                state = state,
                                onBackOrCancel = { viewModel.exitSecretDetail() },
                                onEnterEdit = { viewModel.enterEditSecretMode() },
                                onDraftChange = { draft -> viewModel.updateDraft(draft) },
                                onSave = { viewModel.saveSecretDraft() },
                                onDelete = { viewModel.deleteActiveSecret() },
                                onCopyField = { label, value, sensitive ->
                                    viewModel.copyField(label, value, sensitive)
                                },
                                onGeneratePassword = { len, lower, upper, digits, symbols ->
                                    viewModel.generatePasswordForDraft(len, lower, upper, digits, symbols)
                                },
                            )

                            AppScreen.SETTINGS -> SettingsScreen(
                                state = state,
                                biometricCapability = bioCapability,
                                onBack = { viewModel.closeSettings() },
                                onSaveSettings = { s -> viewModel.updateSettings(s) },
                                onEnableBiometricWithPassword = { pw, onDone ->
                                    viewModel.verifyMasterPasswordForBiometrics(pw) { ref ->
                                        biometricAuth.enrollBiometric(
                                            activity = this@MainActivity,
                                            vaultKey = ref.storageKey,
                                            vaultDisplayName = ref.displayName,
                                            masterPassword = pw,
                                            onSuccess = {
                                                onDone()
                                                viewModel.onBiometricEnrollmentChanged(true)
                                            },
                                            onError = { err ->
                                                onDone()
                                                viewModel.onBiometricEnrollmentChanged(false, err)
                                            },
                                        )
                                    }
                                },
                                onDisableBiometric = {
                                    viewModel.onBiometricEnrollmentChanged(false)
                                },
                            )
                        }

                        if (state.showLocalVaultsDialog) {
                            LocalVaultsDialog(
                                localVaults = state.localVaults,
                                onSelect = { ref ->
                                    viewModel.selectVault(ref)
                                    viewModel.dismissLocalVaultsDialog()
                                },
                                onDismiss = { viewModel.dismissLocalVaultsDialog() },
                            )
                        }

                        if (state.showCreateVaultDialog) {
                            CreateVaultDialog(
                                isBusy = state.isBusy,
                                errorMessage = state.errorMessage,
                                pendingSafCreateRef = pendingSafCreateRef,
                                onPickSafDestination = { suggested ->
                                    val normalized = if (suggested.endsWith(".spmv", ignoreCase = true)) {
                                        suggested
                                    } else {
                                        "$suggested.spmv"
                                    }
                                    createSafDocumentLauncher.launch(normalized)
                                },
                                onCreateLocal = { fileName, pw ->
                                    val ref = storageManager.createLocalVaultRef(fileName)
                                    viewModel.createVault(ref, pw)
                                },
                                onCreateSaf = { ref, pw ->
                                    viewModel.createVault(ref, pw)
                                },
                                onDismiss = {
                                    pendingSafCreateRef = null
                                    viewModel.dismissCreateVaultDialog()
                                },
                            )
                        }

                        if (state.showChangePasswordDialog) {
                            ChangePasswordDialog(
                                isBusy = state.isBusy,
                                errorMessage = state.errorMessage,
                                onSubmit = { newPw, confirmPw ->
                                    viewModel.submitChangePassword(newPw, confirmPw)
                                },
                                onDismiss = { viewModel.dismissChangePasswordDialog() },
                            )
                        }

                        state.pendingConflict?.let { report ->
                            SyncConflictDialog(
                                report = report,
                                onCancelSave = { viewModel.cancelPendingConflict() },
                                onForceOverwrite = { viewModel.forcePendingConflict() },
                            )
                        }

                        if (state.showDeleteVaultDialog && state.selectedVault != null) {
                            DeleteOrForgetVaultDialog(
                                vaultRef = state.selectedVault!!,
                                errorMessage = state.errorMessage,
                                onConfirm = { word -> viewModel.forgetOrDeleteSelectedVault(word) },
                                onDismiss = { viewModel.dismissDeleteVaultDialog() },
                            )
                        }

                        if (state.showAboutDialog) {
                            AboutDialog(
                                onOpenHomepage = {
                                    // Strictly hardcoded compile-time homepage URL only.
                                    runCatching {
                                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(BuildConfig.HOME_PAGE)))
                                    }
                                },
                                onDismiss = { viewModel.dismissAboutDialog() },
                            )
                        }
                    }
                }
            }
        }
    }

    override fun dispatchTouchEvent(ev: MotionEvent?): Boolean {
        if (::autoLockController.isInitialized) {
            autoLockController.registerActivity()
        }
        return super.dispatchTouchEvent(ev)
    }

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        if (::autoLockController.isInitialized) {
            autoLockController.registerActivity()
        }
        return super.dispatchKeyEvent(event)
    }

    override fun onDestroy() {
        if (isFinishing && ::clipboardManager.isInitialized) {
            clipboardManager.clearIfPending()
        }
        super.onDestroy()
    }
}
