package com.pavelstsefanovich.simplepasswordmanager.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.pavelstsefanovich.simplepasswordmanager.BuildConfig
import com.pavelstsefanovich.simplepasswordmanager.model.ConflictReport
import com.pavelstsefanovich.simplepasswordmanager.model.VaultRef
import com.pavelstsefanovich.simplepasswordmanager.model.VaultSourceType

@Composable
fun CreateVaultDialog(
    isBusy: Boolean,
    errorMessage: String?,
    pendingSafCreateRef: VaultRef?,
    onPickSafDestination: (suggestedName: String) -> Unit,
    onCreateLocal: (fileName: String, password: String) -> Unit,
    onCreateSaf: (ref: VaultRef, password: String) -> Unit,
    onDismiss: () -> Unit,
) {
    var useSaf by remember { mutableStateOf(true) }
    var fileName by remember { mutableStateOf("personal.spmv") }
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var localError by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = { if (!isBusy) onDismiss() },
        title = { Text("Create New .spmv Vault") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = useSaf,
                        onClick = { useSaf = true },
                        label = { Text("Files / Drive (SAF)") },
                    )
                    FilterChip(
                        selected = !useSaf,
                        onClick = { useSaf = false },
                        label = { Text("Local App Storage") },
                    )
                }

                if (useSaf) {
                    if (pendingSafCreateRef != null) {
                        Text(
                            text = "Destination: ${pendingSafCreateRef.displayName}",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                    OutlinedButton(
                        onClick = { onPickSafDestination(fileName.ifBlank { "personal.spmv" }) },
                        enabled = !isBusy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(if (pendingSafCreateRef == null) "Choose File Location (SAF)" else "Change Location")
                    }
                } else {
                    OutlinedTextField(
                        value = fileName,
                        onValueChange = { fileName = it },
                        label = { Text("Vault Filename") },
                        singleLine = true,
                        enabled = !isBusy,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                OutlinedTextField(
                    value = password,
                    onValueChange = {
                        password = it
                        localError = null
                    },
                    label = { Text("Master Password") },
                    singleLine = true,
                    enabled = !isBusy,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = confirmPassword,
                    onValueChange = {
                        confirmPassword = it
                        localError = null
                    },
                    label = { Text("Confirm Master Password") },
                    singleLine = true,
                    enabled = !isBusy,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )

                val err = localError ?: errorMessage
                if (err != null) {
                    Text(
                        text = err,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !isBusy,
                onClick = {
                    if (password.isEmpty()) {
                        localError = "Master password cannot be empty."
                        return@Button
                    }
                    if (password != confirmPassword) {
                        localError = "Passwords do not match."
                        return@Button
                    }
                    if (useSaf) {
                        val ref = pendingSafCreateRef
                        if (ref == null) {
                            localError = "Please choose a SAF file location first."
                            return@Button
                        }
                        onCreateSaf(ref, password)
                    } else {
                        onCreateLocal(fileName, password)
                    }
                },
            ) {
                Text(if (isBusy) "Creating..." else "Create Vault")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !isBusy) {
                Text("Cancel")
            }
        },
    )
}

@Composable
fun LocalVaultsDialog(
    localVaults: List<VaultRef>,
    onSelect: (VaultRef) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Local App Vaults") },
        text = {
            if (localVaults.isEmpty()) {
                Text("No local .spmv vaults stored in app-private storage yet.")
            } else {
                LazyColumn(modifier = Modifier.heightIn(max = 280.dp)) {
                    items(localVaults, key = { it.storageKey }) { item ->
                        ListItem(
                            headlineContent = { Text(item.displayName) },
                            leadingContent = { Icon(Icons.Outlined.Storage, contentDescription = null) },
                            modifier = Modifier.clickable { onSelect(item) },
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Close")
            }
        },
    )
}

@Composable
fun ChangePasswordDialog(
    isBusy: Boolean,
    errorMessage: String?,
    onSubmit: (newPassword: String, confirmPassword: String) -> Unit,
    onDismiss: () -> Unit,
) {
    var newPw by remember { mutableStateOf("") }
    var confirmPw by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = { if (!isBusy) onDismiss() },
        title = { Text("Change Master Password") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Re-encrypts the vault with a new Argon2id salt. Any saved biometric unlock for this vault will be cleared.",
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(
                    value = newPw,
                    onValueChange = { newPw = it },
                    label = { Text("New Master Password") },
                    singleLine = true,
                    enabled = !isBusy,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = confirmPw,
                    onValueChange = { confirmPw = it },
                    label = { Text("Confirm Master Password") },
                    singleLine = true,
                    enabled = !isBusy,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (errorMessage != null) {
                    Text(
                        text = errorMessage,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSubmit(newPw, confirmPw) },
                enabled = !isBusy,
            ) {
                Text(if (isBusy) "Updating..." else "Update Password")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !isBusy) {
                Text("Cancel")
            }
        },
    )
}

@Composable
fun SyncConflictDialog(
    report: ConflictReport,
    onCancelSave: () -> Unit,
    onForceOverwrite: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onCancelSave,
        title = { Text("Sync Conflict Detected") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = report.message.ifBlank {
                        "This vault file was modified externally after you unlocked it."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
                if (report.detailsKnown) {
                    Text(
                        text = "Opened revision: ${report.openedRevision}\nRemote revision: ${report.remoteRevision}" +
                            if (report.remoteUpdated.isNotBlank()) "\nRemote updated: ${report.remoteUpdated}" else "",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Text(
                    text = "Another device or cloud sync client updated this file. Force-saving will overwrite the remote file with your local changes.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = {
            Button(
                onClick = onForceOverwrite,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError,
                ),
            ) {
                Text("Force Overwrite")
            }
        },
        dismissButton = {
            TextButton(onClick = onCancelSave) {
                Text("Cancel Save")
            }
        },
    )
}

@Composable
fun DeleteOrForgetVaultDialog(
    vaultRef: VaultRef,
    errorMessage: String?,
    onConfirm: (confirmWord: String) -> Unit,
    onDismiss: () -> Unit,
) {
    val isLocal = vaultRef.type == VaultSourceType.LOCAL
    var confirmWord by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (isLocal) "Delete Vault Permanently" else "Forget Vault") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (isLocal) {
                    Text("This permanently deletes local vault \"${vaultRef.displayName}\" from this device.")
                    OutlinedTextField(
                        value = confirmWord,
                        onValueChange = { confirmWord = it },
                        label = { Text("Type DELETE to confirm") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                } else {
                    Text("Remove \"${vaultRef.displayName}\" from Simple Password Manager recents and release its SAF permission? The file on Google Drive / storage is not deleted.")
                }
                if (errorMessage != null) {
                    Text(
                        text = errorMessage,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(confirmWord) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError,
                ),
            ) {
                Text(if (isLocal) "Delete Vault" else "Forget Vault")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}

@Composable
fun AboutDialog(
    onOpenHomepage: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("About ${BuildConfig.APP_DISPLAY_NAME}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("${BuildConfig.APP_DISPLAY_NAME} v${BuildConfig.VERSION_NAME}", fontWeight = FontWeight.SemiBold)
                Text("Vault Format: Single-File Encrypted Vault (.spmv)", style = MaterialTheme.typography.bodySmall)
                Text("Cryptography: Argon2id KDF + XChaCha20-Poly1305 AEAD", style = MaterialTheme.typography.bodySmall)
                Text("Network Access: Strictly Offline (Zero INTERNET Permission)", style = MaterialTheme.typography.bodySmall)
                Text("Screen Security: FLAG_SECURE Enabled", style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.width(4.dp))
                TextButton(
                    onClick = onOpenHomepage,
                    modifier = Modifier.padding(top = 4.dp),
                ) {
                    Text(BuildConfig.HOME_PAGE)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Close")
            }
        },
    )
}
