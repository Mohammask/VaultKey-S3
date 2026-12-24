package com.vaultkey.s3.ui.screens

import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Casino
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.vaultkey.s3.crypto.TotpEngine
import com.vaultkey.s3.data.VaultOrganization
import com.vaultkey.s3.protocol.UpsertEntryRequest
import com.vaultkey.s3.protocol.VaultEntryDetail

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EntryEditorSheet(
    editingEntry: VaultEntryDetail?,
    suggestedTags: List<String>,
    isBusy: Boolean,
    isSaving: Boolean,
    onGeneratePassword: () -> String,
    onSave: (UpsertEntryRequest) -> Unit,
    onDismiss: () -> Unit
) {
    val isEditing = editingEntry != null
    var title by remember(editingEntry) { mutableStateOf(editingEntry?.title.orEmpty()) }
    var username by remember(editingEntry) { mutableStateOf(editingEntry?.user.orEmpty()) }
    var password by remember(editingEntry) { mutableStateOf(editingEntry?.pass.orEmpty()) }
    var domain by remember(editingEntry) { mutableStateOf(editingEntry?.domain.orEmpty()) }
    var pkgName by remember(editingEntry) { mutableStateOf(editingEntry?.pkg.orEmpty()) }
    var tag by remember(editingEntry) { mutableStateOf(editingEntry?.tag.orEmpty()) }
    var pinned by remember(editingEntry) { mutableStateOf(editingEntry?.pinned ?: false) }
    var totpSecret by remember(editingEntry) { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }

    val cleanedTotp = totpSecret.trim().uppercase().replace(" ", "").replace("-", "")
    val totpInvalid = cleanedTotp.isNotEmpty() && !TotpEngine.isValidBase32(cleanedTotp)
    val canSave = !isBusy && !isSaving && title.isNotBlank() && password.isNotBlank() && !totpInvalid

    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(
        onDismissRequest = { if (!isSaving) onDismiss() },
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
                text = if (isEditing) "Edit Entry" else "New Entry",
                style = MaterialTheme.typography.headlineSmall,
                maxLines = 1
            )
            Text(
                text = "Encrypted and saved directly on your ESP32-S3 dongle.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            OutlinedTextField(
                value = title,
                onValueChange = { title = it },
                label = { Text("Title (e.g. GitHub)") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("editor_title_input")
            )

            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                label = { Text("Username or email") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("editor_username_input")
            )

            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Password") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Next
                ),
                visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    Row {
                        IconButton(
                            onClick = { password = onGeneratePassword() },
                            modifier = Modifier
                                .size(48.dp)
                                .testTag("editor_generate_password_button")
                        ) {
                            Icon(Icons.Rounded.Casino, contentDescription = "Generate password", modifier = Modifier.size(20.dp))
                        }
                        IconButton(
                            onClick = { showPassword = !showPassword },
                            modifier = Modifier.size(48.dp)
                        ) {
                            Icon(
                                imageVector = if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = if (showPassword) "Hide password" else "Show password",
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("editor_password_input")
            )

            OutlinedTextField(
                value = domain,
                onValueChange = { domain = it },
                label = { Text("Domain (e.g. github.com)") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("editor_domain_input")
            )

            OutlinedTextField(
                value = pkgName,
                onValueChange = { pkgName = it },
                label = { Text("Android package (optional)") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("editor_pkg_input")
            )

            OutlinedTextField(
                value = tag,
                onValueChange = { if (it.length <= VaultOrganization.MAX_TAG_LENGTH) tag = it },
                label = { Text("Tag (encrypted, optional)") },
                supportingText = { Text("${tag.length}/${VaultOrganization.MAX_TAG_LENGTH} • Stored inside ESP32-S3 vault") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("editor_tag_input")
            )

            if (suggestedTags.isNotEmpty()) {
                LazyRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(suggestedTags, key = { it.lowercase() }) { suggestion ->
                        val selected = tag.trim().equals(suggestion, ignoreCase = true)
                        FilterChip(
                            selected = selected,
                            onClick = { tag = if (selected) "" else suggestion },
                            label = {
                                Text(
                                    text = suggestion,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        )
                    }
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                    Text(
                        text = "Pin to top",
                        style = MaterialTheme.typography.bodyMedium,
                        maxLines = 1
                    )
                    Text(
                        text = "Synced securely inside encrypted vault",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Switch(
                    checked = pinned,
                    onCheckedChange = { pinned = it },
                    modifier = Modifier.testTag("editor_pinned_switch")
                )
            }

            OutlinedTextField(
                value = totpSecret,
                onValueChange = { totpSecret = it },
                label = {
                    Text(
                        if (editingEntry?.hasTotp == true) "New 2FA secret (blank keeps existing)" else "2FA Base32 secret (optional)",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                },
                isError = totpInvalid,
                supportingText = {
                    Text(
                        if (totpInvalid) {
                            "Invalid Base32 characters (use A-Z, 2-7)"
                        } else {
                            "Never leaves the ESP32-S3 after saving"
                        }
                    )
                },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("editor_totp_input")
            )

            Spacer(Modifier.height(4.dp))

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        onSave(
                            UpsertEntryRequest(
                                id = editingEntry?.id ?: 0,
                                title = title.trim(),
                                user = username.trim(),
                                pass = password,
                                domain = domain.trim(),
                                pkg = pkgName.trim(),
                                tag = VaultOrganization.normalizeTagName(tag),
                                pinned = pinned,
                                totpSecret = cleanedTotp.ifBlank { null },
                                totpDigits = 6,
                                totpPeriod = 30
                            )
                        )
                    },
                    enabled = canSave,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp)
                        .testTag("editor_save_button")
                ) {
                    if (isSaving) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Saving...", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                    } else {
                        Icon(Icons.Rounded.Save, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Save to Dongle", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                    }
                }

                OutlinedButton(
                    onClick = onDismiss,
                    enabled = !isSaving,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                ) {
                    Text("Cancel", maxLines = 1, softWrap = false)
                }
            }
        }
    }
}
