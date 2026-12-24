package com.vaultkey.s3.ui.components

import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.LockReset
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChangeMasterPasswordSheet(
    isUpdating: Boolean,
    errorText: String?,
    onClearError: () -> Unit = {},
    onSubmit: (currentPassword: String, newPassword: String) -> Unit,
    onDismiss: () -> Unit
) {
    var currentPass by remember { mutableStateOf("") }
    var newPass by remember { mutableStateOf("") }
    var confirmPass by remember { mutableStateOf("") }
    var showCurrent by remember { mutableStateOf(false) }
    var showNew by remember { mutableStateOf(false) }

    val tooShort = newPass.isNotEmpty() && newPass.length < 8
    val mismatch = confirmPass.isNotEmpty() && confirmPass != newPass
    val canSubmit = !isUpdating && currentPass.isNotEmpty() && newPass.length >= 8 && newPass == confirmPass

    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(
        onDismissRequest = { if (!isUpdating) onDismiss() },
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "Change Master Password",
                style = MaterialTheme.typography.headlineSmall,
                maxLines = 1
            )
            Text(
                text = "Re-wraps your vault key with a fresh salt. Existing logins and Passkeys remain intact.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            if (!errorText.isNullOrBlank()) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = errorText,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            OutlinedTextField(
                value = currentPass,
                onValueChange = {
                    currentPass = it
                    if (!errorText.isNullOrBlank()) onClearError()
                },
                enabled = !isUpdating,
                label = { Text("Current password") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Next
                ),
                visualTransformation = if (showCurrent) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = { showCurrent = !showCurrent }, modifier = Modifier.size(48.dp)) {
                        Icon(
                            imageVector = if (showCurrent) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                            contentDescription = if (showCurrent) "Hide password" else "Show password"
                        )
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("change_pw_current_input")
            )

            OutlinedTextField(
                value = newPass,
                onValueChange = {
                    newPass = it
                    if (!errorText.isNullOrBlank()) onClearError()
                },
                enabled = !isUpdating,
                label = { Text("New password") },
                singleLine = true,
                isError = tooShort,
                supportingText = {
                    Text(if (tooShort) "Must be at least 8 characters" else "Minimum 8 characters")
                },
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Next
                ),
                visualTransformation = if (showNew) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = { showNew = !showNew }, modifier = Modifier.size(48.dp)) {
                        Icon(
                            imageVector = if (showNew) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                            contentDescription = if (showNew) "Hide password" else "Show password"
                        )
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("change_pw_new_input")
            )

            OutlinedTextField(
                value = confirmPass,
                onValueChange = {
                    confirmPass = it
                    if (!errorText.isNullOrBlank()) onClearError()
                },
                enabled = !isUpdating,
                label = { Text("Confirm new password") },
                singleLine = true,
                isError = mismatch,
                supportingText = if (mismatch) {
                    { Text("Passwords do not match") }
                } else null,
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Done
                ),
                visualTransformation = if (showNew) VisualTransformation.None else PasswordVisualTransformation(),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("change_pw_confirm_input")
            )

            Spacer(Modifier.height(4.dp))

            Button(
                onClick = { onSubmit(currentPass, newPass) },
                enabled = canSubmit,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp)
                    .testTag("change_pw_submit_button")
            ) {
                if (isUpdating) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("Updating...", maxLines = 1, softWrap = false)
                } else {
                    Icon(Icons.Rounded.LockReset, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Update Master Password", maxLines = 1, softWrap = false)
                }
            }

            OutlinedButton(
                onClick = onDismiss,
                enabled = !isUpdating,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
            ) {
                Text("Cancel", maxLines = 1, softWrap = false)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FidoPinSheet(
    pinAlreadySet: Boolean,
    retriesRemaining: Int,
    maxRetries: Int,
    isBlocked: Boolean,
    isUpdating: Boolean,
    errorText: String?,
    onClearError: () -> Unit = {},
    onSubmit: (currentPin: String?, newPin: String?, masterPassword: String?, maxRetries: Int?) -> Unit,
    onDismiss: () -> Unit
) {
    var useMasterRecovery by remember(pinAlreadySet, isBlocked) { mutableStateOf(isBlocked) }
    var currentPin by remember { mutableStateOf("") }
    var masterPassword by remember { mutableStateOf("") }
    var newPin by remember { mutableStateOf("") }
    var confirmPin by remember { mutableStateOf("") }
    var selectedMaxRetries by remember(maxRetries) {
        mutableIntStateOf(if (maxRetries in listOf(3, 5, 8)) maxRetries else 8)
    }
    var showPin by remember { mutableStateOf(false) }
    var showMaster by remember { mutableStateOf(false) }

    val recoveryActive = pinAlreadySet && (isBlocked || useMasterRecovery)
    val maxChanged = selectedMaxRetries != maxRetries
    val newBytes = newPin.toByteArray(Charsets.UTF_8).size
    val invalidLen = newPin.isNotEmpty() && (newBytes < 4 || newBytes > 63)
    val mismatch = confirmPin.isNotEmpty() && confirmPin != newPin
    /* Allow saving retry limit alone both when a PIN is set and when unset */
    val onlyUpdatingMax = !recoveryActive &&
        currentPin.isEmpty() && newPin.isEmpty() && confirmPin.isEmpty() && maxChanged

    val canSubmit = !isUpdating && if (onlyUpdatingMax) {
        true
    } else if (recoveryActive) {
        masterPassword.isNotEmpty() && newBytes in 4..63 && newPin == confirmPin
    } else {
        (!pinAlreadySet || currentPin.isNotEmpty()) && newBytes in 4..63 && newPin == confirmPin
    }

    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(
        onDismissRequest = { if (!isUpdating) onDismiss() },
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = when {
                    isBlocked -> "Unlock & Reset FIDO2 PIN"
                    recoveryActive -> "Recover FIDO2 PIN"
                    pinAlreadySet -> "Change FIDO2 PIN"
                    else -> "Set FIDO2 PIN"
                },
                style = MaterialTheme.typography.headlineSmall,
                maxLines = 1
            )
            Text(
                text = when {
                    recoveryActive -> "Passkeys are preserved. Verify your Master Password to set a new FIDO2 PIN."
                    pinAlreadySet -> "Re-wraps your Passkey root key ($retriesRemaining/$maxRetries tries remaining). Passkeys stay intact."
                    else -> "Enables standalone USB Passkey sign-in without unlocking this app."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            // Compact max PIN attempts selector matching Auto-lock timeout pill style
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "Max PIN attempts",
                    style = MaterialTheme.typography.labelLarge,
                    maxLines = 1
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    listOf(3, 5, 8).forEach { limit ->
                        val selected = selectedMaxRetries == limit
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = if (selected) {
                                MaterialTheme.colorScheme.primaryContainer
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerHigh
                            },
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .border(
                                    width = 1.dp,
                                    color = if (selected) {
                                        MaterialTheme.colorScheme.primary
                                    } else {
                                        MaterialTheme.colorScheme.outline.copy(alpha = 0.5f)
                                    },
                                    shape = RoundedCornerShape(10.dp)
                                )
                                .clip(RoundedCornerShape(10.dp))
                                .clickable(enabled = !isUpdating) {
                                    selectedMaxRetries = limit
                                    if (!errorText.isNullOrBlank()) onClearError()
                                }
                                .testTag("fido_max_retries_${limit}_chip")
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Text(
                                    text = "$limit",
                                    style = MaterialTheme.typography.labelLarge,
                                    color = if (selected) {
                                        MaterialTheme.colorScheme.onPrimaryContainer
                                    } else {
                                        MaterialTheme.colorScheme.onSurface
                                    },
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                        }
                    }
                }
            }

            if (!errorText.isNullOrBlank()) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = errorText,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            if (recoveryActive) {
                OutlinedTextField(
                    value = masterPassword,
                    onValueChange = {
                        masterPassword = it
                        if (!errorText.isNullOrBlank()) onClearError()
                    },
                    enabled = !isUpdating,
                    label = { Text("Master password") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Next
                    ),
                    visualTransformation = if (showMaster) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showMaster = !showMaster }, modifier = Modifier.size(48.dp)) {
                            Icon(
                                imageVector = if (showMaster) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = if (showMaster) "Hide password" else "Show password"
                            )
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("fido_recovery_master_input")
                )
            } else if (pinAlreadySet) {
                OutlinedTextField(
                    value = currentPin,
                    onValueChange = {
                        if (it.toByteArray(Charsets.UTF_8).size <= 63) {
                            currentPin = it
                            if (!errorText.isNullOrBlank()) onClearError()
                        }
                    },
                    enabled = !isUpdating,
                    label = { Text("Current FIDO2 PIN") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Next
                    ),
                    visualTransformation = if (showPin) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showPin = !showPin }, modifier = Modifier.size(48.dp)) {
                            Icon(
                                imageVector = if (showPin) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = if (showPin) "Hide PIN" else "Show PIN"
                            )
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("fido_pin_current_input")
                )
            }

            OutlinedTextField(
                value = newPin,
                onValueChange = {
                    if (it.toByteArray(Charsets.UTF_8).size <= 63) {
                        newPin = it
                        if (!errorText.isNullOrBlank()) onClearError()
                    }
                },
                enabled = !isUpdating,
                label = { Text("New FIDO2 PIN (4-63 chars)") },
                singleLine = true,
                isError = invalidLen,
                supportingText = {
                    Text(
                        when {
                            invalidLen -> "Must be 4 to 63 UTF-8 bytes"
                            onlyUpdatingMax -> "Tap Save Retry Limit to update attempt limit only."
                            !isBlocked && !recoveryActive -> "Leave blank to update only max attempts."
                            else -> "Used to verify USB Passkey sign-ins."
                        }
                    )
                },
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Next
                ),
                visualTransformation = if (showPin) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = if (!pinAlreadySet || recoveryActive) {
                    {
                        IconButton(onClick = { showPin = !showPin }, modifier = Modifier.size(48.dp)) {
                            Icon(
                                imageVector = if (showPin) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = if (showPin) "Hide PIN" else "Show PIN"
                            )
                        }
                    }
                } else null,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("fido_pin_new_input")
            )

            OutlinedTextField(
                value = confirmPin,
                onValueChange = {
                    if (it.toByteArray(Charsets.UTF_8).size <= 63) {
                        confirmPin = it
                        if (!errorText.isNullOrBlank()) onClearError()
                    }
                },
                enabled = !isUpdating,
                label = { Text("Confirm new PIN") },
                singleLine = true,
                isError = mismatch,
                supportingText = if (mismatch) {
                    { Text("PINs do not match") }
                } else null,
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Done
                ),
                visualTransformation = if (showPin) VisualTransformation.None else PasswordVisualTransformation(),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("fido_pin_confirm_input")
            )

            if (pinAlreadySet && !isBlocked) {
                TextButton(
                    onClick = {
                        useMasterRecovery = !useMasterRecovery
                        if (!errorText.isNullOrBlank()) onClearError()
                    },
                    enabled = !isUpdating,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .testTag("fido_toggle_recovery_button")
                ) {
                    Text(
                        text = if (useMasterRecovery) {
                            "Use current FIDO2 PIN instead"
                        } else {
                            "Forgot PIN? Verify with Master Password"
                        },
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }

            Spacer(Modifier.height(4.dp))

            Button(
                onClick = {
                    if (onlyUpdatingMax) {
                        onSubmit(null, null, null, selectedMaxRetries)
                    } else if (recoveryActive) {
                        onSubmit(null, newPin, masterPassword, if (maxChanged) selectedMaxRetries else null)
                    } else {
                        onSubmit(
                            if (pinAlreadySet) currentPin else null,
                            newPin,
                            null,
                            if (maxChanged) selectedMaxRetries else null
                        )
                    }
                },
                enabled = canSubmit,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp)
                    .testTag("fido_pin_submit_button")
            ) {
                if (isUpdating) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("Updating...", maxLines = 1, softWrap = false)
                } else {
                    Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = when {
                            onlyUpdatingMax -> "Save Retry Limit"
                            recoveryActive -> "Reset FIDO2 PIN"
                            pinAlreadySet -> "Update FIDO2 PIN"
                            else -> "Save FIDO2 PIN"
                        },
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }

            OutlinedButton(
                onClick = onDismiss,
                enabled = !isUpdating,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
            ) {
                Text("Cancel", maxLines = 1, softWrap = false)
            }
        }
    }
}
