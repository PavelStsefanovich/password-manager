package com.pavelstsefanovich.simplepasswordmanager.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.pavelstsefanovich.simplepasswordmanager.model.AppSettings
import com.pavelstsefanovich.simplepasswordmanager.model.ThemeMode
import com.pavelstsefanovich.simplepasswordmanager.security.BiometricCapability
import com.pavelstsefanovich.simplepasswordmanager.ui.VaultUiState
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    state: VaultUiState,
    biometricCapability: BiometricCapability,
    onBack: () -> Unit,
    onSaveSettings: (AppSettings) -> Unit,
    onEnableBiometricWithPassword: (String, onDone: () -> Unit) -> Unit,
    onDisableBiometric: () -> Unit,
) {
    BackHandler(onBack = onBack)

    var showEnableBioDialog by remember { mutableStateOf(false) }
    var bioConfirmPassword by remember { mutableStateOf("") }

    val settings = state.settings

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Settings", fontWeight = FontWeight.SemiBold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp, vertical = 12.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text("Appearance", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        ThemeMode.entries.forEach { mode ->
                            FilterChip(
                                selected = settings.themeMode == mode,
                                onClick = { onSaveSettings(settings.copy(themeMode = mode)) },
                                label = {
                                    Text(
                                        when (mode) {
                                            ThemeMode.SYSTEM -> "System"
                                            ThemeMode.LIGHT -> "Light"
                                            ThemeMode.DARK -> "Dark"
                                        }
                                    )
                                },
                            )
                        }
                    }
                }
            }

            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text("Auto-Lock & Clipboard", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)

                    Text("Background Grace Period", style = MaterialTheme.typography.labelMedium)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(0 to "Immediate", 15 to "15s", 30 to "30s", 60 to "60s").forEach { (sec, label) ->
                            FilterChip(
                                selected = settings.backgroundGraceSec == sec,
                                onClick = { onSaveSettings(settings.copy(backgroundGraceSec = sec)) },
                                label = { Text(label) },
                            )
                        }
                    }

                    Text("Foreground Inactivity Lock", style = MaterialTheme.typography.labelMedium)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(60 to "1 min", 120 to "2 min", 300 to "5 min", 600 to "10 min").forEach { (sec, label) ->
                            FilterChip(
                                selected = settings.foregroundTimeoutSec == sec,
                                onClick = { onSaveSettings(settings.copy(foregroundTimeoutSec = sec)) },
                                label = { Text(label) },
                            )
                        }
                    }

                    var clipSliderSec by remember(settings.clipboardClearSec) {
                        mutableFloatStateOf(settings.clipboardClearSec.coerceIn(5, 120).toFloat())
                    }
                    val displayedClipSec = ((clipSliderSec / 5f).roundToInt() * 5).coerceIn(5, 120)
                    Text(
                        text = "Clear Copied Secret After: ${displayedClipSec}s (5–120s)",
                        style = MaterialTheme.typography.labelMedium,
                    )
                    Slider(
                        value = clipSliderSec,
                        onValueChange = { clipSliderSec = it },
                        onValueChangeFinished = {
                            val snapped = ((clipSliderSec / 5f).roundToInt() * 5).coerceIn(5, 120)
                            clipSliderSec = snapped.toFloat()
                            onSaveSettings(settings.copy(clipboardClearSec = snapped))
                        },
                        valueRange = 5f..120f,
                        steps = 22,
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(15 to "15s", 30 to "30s", 60 to "60s", 90 to "90s", 120 to "120s").forEach { (sec, label) ->
                            FilterChip(
                                selected = settings.clipboardClearSec == sec,
                                onClick = {
                                    clipSliderSec = sec.toFloat()
                                    onSaveSettings(settings.copy(clipboardClearSec = sec))
                                },
                                label = { Text(label) },
                            )
                        }
                    }
                }
            }

            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Outlined.Fingerprint, contentDescription = null)
                            Spacer(Modifier.width(10.dp))
                            Column {
                                Text(
                                    text = "Biometric Unlock",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                val subtitle = when {
                                    state.selectedVault == null -> "Select a vault first"
                                    biometricCapability == BiometricCapability.NO_HARDWARE -> "No biometric hardware available"
                                    biometricCapability == BiometricCapability.NOT_ENROLLED -> "No strong biometrics enrolled in Android Settings"
                                    !state.isUnlocked && !state.biometricEnrolled -> "Unlock your vault first to enable biometrics"
                                    else -> "Local Android Keystore AES-GCM (zero cloud / Play services)"
                                }
                                Text(
                                    text = subtitle,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        val canToggle = state.selectedVault != null &&
                            biometricCapability == BiometricCapability.AVAILABLE &&
                            (state.biometricEnrolled || state.isUnlocked)
                        Switch(
                            checked = state.biometricEnrolled,
                            enabled = canToggle && !state.isBusy,
                            onCheckedChange = { wantEnable ->
                                if (wantEnable) {
                                    bioConfirmPassword = ""
                                    showEnableBioDialog = true
                                } else {
                                    onDisableBiometric()
                                }
                            },
                        )
                    }
                }
            }
        }
    }

    if (showEnableBioDialog) {
        AlertDialog(
            onDismissRequest = {
                bioConfirmPassword = ""
                showEnableBioDialog = false
            },
            title = { Text("Confirm Master Password") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Enter your master password to wrap it with a hardware-backed Android Keystore biometric key for ${state.selectedVault?.displayName ?: "this vault"}.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    OutlinedTextField(
                        value = bioConfirmPassword,
                        onValueChange = { bioConfirmPassword = it },
                        label = { Text("Master Password") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            autoCorrectEnabled = false,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (state.errorMessage != null) {
                        Text(
                            text = state.errorMessage,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val pw = bioConfirmPassword
                        onEnableBiometricWithPassword(pw) {
                            bioConfirmPassword = ""
                            showEnableBioDialog = false
                        }
                    },
                    enabled = bioConfirmPassword.isNotEmpty() && !state.isBusy,
                ) {
                    Text("Continue")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        bioConfirmPassword = ""
                        showEnableBioDialog = false
                    },
                ) {
                    Text("Cancel")
                }
            },
        )
    }
}
