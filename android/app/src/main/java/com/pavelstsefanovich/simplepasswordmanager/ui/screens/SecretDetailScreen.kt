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
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Casino
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Save
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.pavelstsefanovich.simplepasswordmanager.model.SecretDraft
import com.pavelstsefanovich.simplepasswordmanager.ui.SecretScreenMode
import com.pavelstsefanovich.simplepasswordmanager.ui.VaultUiState
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SecretDetailScreen(
    state: VaultUiState,
    onBackOrCancel: () -> Unit,
    onEnterEdit: () -> Unit,
    onDraftChange: (SecretDraft) -> Unit,
    onSave: () -> Unit,
    onDelete: () -> Unit,
    onCopyField: (label: String, value: String, isSensitive: Boolean) -> Unit,
    onGeneratePassword: (length: Int, lower: Boolean, upper: Boolean, digits: Boolean, symbols: Boolean) -> Unit,
) {
    BackHandler(onBack = onBackOrCancel)

    val mode = state.secretMode
    val isView = mode == SecretScreenMode.VIEW
    val isEdit = mode == SecretScreenMode.EDIT
    val isWritable = state.selectedVault?.isWritable != false
    val draft = state.secretDraft

    var showSecret by remember(mode, state.activeSecret?.id) { mutableStateOf(false) }
    var showGenerator by remember(mode) { mutableStateOf(false) }
    var showDeleteConfirm by remember { mutableStateOf(false) }

    var genLength by remember { mutableFloatStateOf(20f) }
    var genLower by remember { mutableStateOf(true) }
    var genUpper by remember { mutableStateOf(true) }
    var genDigits by remember { mutableStateOf(true) }
    var genSymbols by remember { mutableStateOf(true) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = when (mode) {
                            SecretScreenMode.VIEW -> "View Secret"
                            SecretScreenMode.EDIT -> "Edit Secret"
                            SecretScreenMode.ADD -> "Add Secret"
                        },
                        fontWeight = FontWeight.SemiBold,
                    )
                },
                navigationIcon = {
                    IconButton(onClick = onBackOrCancel, enabled = !state.isBusy) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    if (isView && isWritable) {
                        IconButton(onClick = onEnterEdit) {
                            Icon(Icons.Outlined.Edit, contentDescription = "Edit Secret")
                        }
                    }
                    if (isEdit && isWritable) {
                        IconButton(
                            onClick = { showDeleteConfirm = true },
                            enabled = !state.isBusy,
                        ) {
                            Icon(
                                Icons.Outlined.DeleteOutline,
                                contentDescription = "Delete Secret",
                                tint = MaterialTheme.colorScheme.error,
                            )
                        }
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
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (isView && state.activeSecret != null && state.activeSecret.updatedAt.isNotBlank()) {
                Text(
                    text = "Updated ${state.activeSecret.updatedAt}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            OutlinedTextField(
                value = draft.name,
                onValueChange = { onDraftChange(draft.copy(name = it)) },
                label = { Text("Name") },
                readOnly = isView,
                singleLine = true,
                enabled = !state.isBusy,
                trailingIcon = if (isView && draft.name.isNotEmpty()) {
                    {
                        IconButton(onClick = { onCopyField("Name", draft.name, false) }) {
                            Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy Name")
                        }
                    }
                } else {
                    null
                },
                modifier = Modifier.fillMaxWidth(),
            )

            OutlinedTextField(
                value = draft.identity,
                onValueChange = { onDraftChange(draft.copy(identity = it)) },
                label = { Text("Identity / Username") },
                readOnly = isView,
                singleLine = true,
                enabled = !state.isBusy,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                trailingIcon = if (draft.identity.isNotEmpty()) {
                    {
                        IconButton(onClick = { onCopyField("Identity", draft.identity, false) }) {
                            Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy Identity")
                        }
                    }
                } else {
                    null
                },
                modifier = Modifier.fillMaxWidth(),
            )

            OutlinedTextField(
                value = draft.secret,
                onValueChange = { onDraftChange(draft.copy(secret = it)) },
                label = { Text("Secret / Password") },
                readOnly = isView,
                singleLine = true,
                enabled = !state.isBusy,
                textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace),
                visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    autoCorrectEnabled = false,
                ),
                trailingIcon = {
                    Row {
                        IconButton(onClick = { showSecret = !showSecret }) {
                            Icon(
                                imageVector = if (showSecret) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                contentDescription = if (showSecret) "Hide Secret" else "Show Secret",
                            )
                        }
                        if (draft.secret.isNotEmpty()) {
                            IconButton(onClick = { onCopyField("Secret", draft.secret, true) }) {
                                Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy Secret")
                            }
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            )

            if (!isView) {
                OutlinedButton(
                    onClick = { showGenerator = !showGenerator },
                    enabled = !state.isBusy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Outlined.Casino, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text(if (showGenerator) "Hide Password Generator" else "Generate Strong Password")
                }

                if (showGenerator) {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            val lengthInt = genLength.roundToInt()
                            Text(
                                text = "Length: $lengthInt",
                                style = MaterialTheme.typography.labelLarge,
                            )
                            Slider(
                                value = genLength,
                                onValueChange = { genLength = it },
                                valueRange = 8f..64f,
                                steps = 55,
                            )
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                FilterChip(
                                    selected = genLower,
                                    onClick = { genLower = !genLower },
                                    label = { Text("a-z") },
                                )
                                FilterChip(
                                    selected = genUpper,
                                    onClick = { genUpper = !genUpper },
                                    label = { Text("A-Z") },
                                )
                                FilterChip(
                                    selected = genDigits,
                                    onClick = { genDigits = !genDigits },
                                    label = { Text("0-9") },
                                )
                                FilterChip(
                                    selected = genSymbols,
                                    onClick = { genSymbols = !genSymbols },
                                    label = { Text("!@#") },
                                )
                            }
                            Button(
                                onClick = {
                                    showSecret = true
                                    onGeneratePassword(
                                        lengthInt,
                                        genLower,
                                        genUpper,
                                        genDigits,
                                        genSymbols,
                                    )
                                },
                                enabled = !state.isBusy && (genLower || genUpper || genDigits || genSymbols),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("Generate & Fill Secret")
                            }
                        }
                    }
                }
            }

            OutlinedTextField(
                value = draft.url,
                onValueChange = { onDraftChange(draft.copy(url = it)) },
                label = { Text("URL") },
                readOnly = isView,
                singleLine = true,
                enabled = !state.isBusy,
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Uri,
                    autoCorrectEnabled = false,
                ),
                trailingIcon = if (draft.url.isNotEmpty()) {
                    {
                        IconButton(onClick = { onCopyField("URL", draft.url, false) }) {
                            Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy URL")
                        }
                    }
                } else {
                    null
                },
                modifier = Modifier.fillMaxWidth(),
            )

            OutlinedTextField(
                value = draft.notes,
                onValueChange = { onDraftChange(draft.copy(notes = it)) },
                label = { Text("Notes") },
                readOnly = isView,
                minLines = 3,
                maxLines = 8,
                enabled = !state.isBusy,
                modifier = Modifier.fillMaxWidth(),
            )

            if (state.errorMessage != null) {
                Text(
                    text = state.errorMessage,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            if (!isView) {
                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    OutlinedButton(
                        onClick = onBackOrCancel,
                        enabled = !state.isBusy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = onSave,
                        enabled = !state.isBusy,
                        modifier = Modifier.weight(1f),
                    ) {
                        if (state.isBusy) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                            )
                            Spacer(Modifier.width(8.dp))
                            Text("Saving...")
                        } else {
                            Icon(Icons.Outlined.Save, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Save")
                        }
                    }
                }
            }
        }
    }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            title = { Text("Delete Secret") },
            text = { Text("Are you sure you want to delete \"${draft.name}\"?") },
            confirmButton = {
                Button(
                    onClick = {
                        showDeleteConfirm = false
                        onDelete()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text("Delete")
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteConfirm = false }) {
                    Text("Cancel")
                }
            },
        )
    }
}
