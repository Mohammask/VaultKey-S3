package com.vaultkey.s3.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Label
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.Pin
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.outlined.Circle
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vaultkey.s3.ui.theme.JetBrainsMonoFontFamily
import com.vaultkey.s3.ui.theme.LedAmber
import com.vaultkey.s3.ui.theme.LedCrimson
import com.vaultkey.s3.data.VaultOrganization
import com.vaultkey.s3.data.VaultSessionSnapshot
import com.vaultkey.s3.protocol.AutoTypeMode
import com.vaultkey.s3.protocol.TotpResponse
import com.vaultkey.s3.protocol.VaultEntryDetail
import com.vaultkey.s3.protocol.VaultEntrySummary
import com.vaultkey.s3.ui.components.BootTouchPromptBanner
import com.vaultkey.s3.ui.components.TotpCountdownRing
import com.vaultkey.s3.ui.components.VaultLoadingSkeleton

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultScreen(
    session: VaultSessionSnapshot,
    searchQuery: String,
    filterOnly2fa: Boolean,
    selectedTagFilter: String?,
    customTags: List<String>,
    isSelectionMode: Boolean,
    selectedEntryIds: Set<Int>,
    bulkDeleteProgress: Pair<Int, Int>?,
    tagSheetOpen: Boolean,
    totpByEntryId: Map<Int, TotpResponse>,
    copyingEntryId: Int?,
    selectedDetail: VaultEntryDetail?,
    liveTotp: TotpResponse?,
    isLoadingDetail: Boolean,
    requireTouchDefault: Boolean,
    winAltAutoType: Boolean,
    onToggleWinAltAutoType: () -> Unit,
    onSearchChange: (String) -> Unit,
    onToggle2faFilter: () -> Unit,
    onTagFilterSelect: (String?) -> Unit,
    onEntryClick: (VaultEntrySummary) -> Unit,
    onEntryLongPress: (VaultEntrySummary) -> Unit,
    onToggleEntrySelection: (VaultEntrySummary) -> Unit,
    onToggleSelectAll: (List<Int>) -> Unit,
    onExitSelectionMode: () -> Unit,
    onPinSelected: () -> Unit,
    onOpenTagSheet: () -> Unit,
    onDismissTagSheet: () -> Unit,
    onCreateAndAssignTag: (String) -> Boolean,
    onDeleteCustomTag: (String) -> Unit,
    onAssignTag: (String?) -> Unit,
    onBulkDeleteConfirm: () -> Unit,
    onCloseDetail: () -> Unit,
    onAddEntryClick: () -> Unit,
    onEditEntryClick: (VaultEntryDetail) -> Unit,
    onDeleteEntry: (Int) -> Unit,
    onCopyEntryPassword: (VaultEntrySummary) -> Unit,
    onCopyEntryTotp: (Int) -> Unit,
    onCopySensitive: (String, String) -> Unit,
    onTriggerAutoType: (entryId: Int, mode: AutoTypeMode, requireTouch: Boolean) -> Unit,
    onLockVault: () -> Unit,
    modifier: Modifier = Modifier
) {
    val activeTags = remember(session.entries, customTags) {
        VaultOrganization.activeTagsFromEntries(session.entries, customTags)
    }

    val allKnownTags = remember(customTags, session.entries) {
        (customTags + session.entries.map { it.tag })
            .map { VaultOrganization.normalizeTagName(it) }
            .filter { it.isNotEmpty() }
            .distinctBy { it.lowercase() }
    }

    val filteredEntries = remember(
        session.entries,
        searchQuery,
        filterOnly2fa,
        selectedTagFilter
    ) {
        val q = searchQuery.trim().lowercase()
        val matched = session.entries.filter { entry ->
            val matches2fa = !filterOnly2fa || entry.hasTotp
            val matchesTag = selectedTagFilter == null ||
                entry.tag.equals(selectedTagFilter, ignoreCase = true)
            val matchesQuery = q.isEmpty() ||
                entry.title.lowercase().contains(q) ||
                entry.user.lowercase().contains(q) ||
                entry.domain.lowercase().contains(q) ||
                entry.pkg.lowercase().contains(q) ||
                entry.tag.lowercase().contains(q)
            matches2fa && matchesTag && matchesQuery
        }
        VaultOrganization.sortEntriesEncrypted(matched)
    }

    val visibleIds = remember(filteredEntries) { filteredEntries.map { it.id } }
    val allVisibleSelected = visibleIds.isNotEmpty() && visibleIds.all { it in selectedEntryIds }
    val allSelectedPinned = selectedEntryIds.isNotEmpty() && selectedEntryIds.all { id ->
        session.entries.firstOrNull { it.id == id }?.pinned == true
    }
    val anySelectedHasTag = remember(selectedEntryIds, session.entries) {
        selectedEntryIds.any { id ->
            session.entries.firstOrNull { it.id == id }?.tag?.isNotBlank() == true
        }
    }
    var confirmBulkDelete by remember { mutableStateOf(false) }

    BackHandler(enabled = isSelectionMode && bulkDeleteProgress == null) {
        onExitSelectionMode()
    }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 640.dp)
                .padding(horizontal = 16.dp)
        ) {
            Spacer(Modifier.height(10.dp))

            if (isSelectionMode) {
                SelectionActionHeader(
                    selectedCount = selectedEntryIds.size,
                    allVisibleSelected = allVisibleSelected,
                    allSelectedPinned = allSelectedPinned,
                    isDeleting = bulkDeleteProgress != null,
                    onClose = onExitSelectionMode,
                    onToggleSelectAll = { onToggleSelectAll(visibleIds) },
                    onPinClick = onPinSelected,
                    onTagClick = onOpenTagSheet,
                    onDeleteClick = { if (selectedEntryIds.isNotEmpty()) confirmBulkDelete = true }
                )
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = onSearchChange,
                        placeholder = {
                            Text(
                                text = "Search vault...",
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        },
                        leadingIcon = {
                            Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(20.dp))
                        },
                        trailingIcon = {
                            if (searchQuery.isNotEmpty()) {
                                IconButton(
                                    onClick = { onSearchChange("") },
                                    modifier = Modifier.size(48.dp)
                                ) {
                                    Icon(Icons.Rounded.Close, contentDescription = "Clear search", modifier = Modifier.size(18.dp))
                                }
                            }
                        },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("vault_search_input")
                    )

                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier
                            .size(52.dp)
                            .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.5f), RoundedCornerShape(14.dp))
                            .testTag("lock_vault_button")
                    ) {
                        IconButton(onClick = onLockVault, modifier = Modifier.fillMaxSize()) {
                            Icon(
                                imageVector = Icons.Rounded.Lock,
                                contentDescription = "Lock vault",
                                tint = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    }
                }
            }

            Spacer(Modifier.height(10.dp))

            // Clean horizontally scrollable filter chips (All, 2FA, dynamic custom tags in use)
            LazyRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                item {
                    FilterChip(
                        selected = !filterOnly2fa && selectedTagFilter == null,
                        onClick = {
                            if (filterOnly2fa) onToggle2faFilter()
                            if (selectedTagFilter != null) onTagFilterSelect(null)
                        },
                        label = {
                            Text(
                                text = "All (${session.entries.size})",
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        },
                        modifier = Modifier.testTag("filter_all_chip")
                    )
                }
                item {
                    FilterChip(
                        selected = filterOnly2fa,
                        onClick = onToggle2faFilter,
                        label = {
                            Text(
                                text = "2FA (${session.entries.count { it.hasTotp }})",
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        },
                        leadingIcon = {
                            Icon(Icons.Rounded.Pin, contentDescription = null, modifier = Modifier.size(16.dp))
                        },
                        modifier = Modifier.testTag("filter_2fa_chip")
                    )
                }
                items(activeTags, key = { it.lowercase() }) { tagName ->
                    val count = session.entries.count {
                        it.tag.equals(tagName, ignoreCase = true)
                    }
                    FilterChip(
                        selected = selectedTagFilter?.equals(tagName, ignoreCase = true) == true,
                        onClick = { onTagFilterSelect(tagName) },
                        label = {
                            Text(
                                text = "$tagName ($count)",
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        },
                        modifier = Modifier.testTag("filter_tag_${tagName.lowercase()}")
                    )
                }
            }

            // Standalone tappable compact keyboard mode pill below the filter row (never clipped)
            if (!isSelectionMode) {
                val pillBg = if (winAltAutoType) {
                    MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
                } else {
                    MaterialTheme.colorScheme.surfaceContainerHigh
                }
                val pillFg = if (winAltAutoType) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                }
                val pillBorder = if (winAltAutoType) {
                    MaterialTheme.colorScheme.primary.copy(alpha = 0.4f)
                } else {
                    MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 2.dp, bottom = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = pillBg,
                        modifier = Modifier
                            .border(1.dp, pillBorder, RoundedCornerShape(8.dp))
                            .clip(RoundedCornerShape(8.dp))
                            .clickable(onClick = onToggleWinAltAutoType)
                            .testTag("toggle_win_alt_chip")
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Keyboard,
                                contentDescription = null,
                                modifier = Modifier.size(13.dp),
                                tint = pillFg
                            )
                            Text(
                                text = if (winAltAutoType) "PC: Alt-Code (Win)" else "PC: EN (US)",
                                style = MaterialTheme.typography.labelSmall,
                                color = pillFg,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }

            BootTouchPromptBanner(
                visible = session.waitingForBootTouch && selectedDetail == null,
                modifier = Modifier.padding(top = 6.dp)
            )

            Spacer(Modifier.height(4.dp))

            when {
                session.isLoadingEntries && session.entries.isEmpty() -> {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            text = "Loading vault entries...",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1
                        )
                        VaultLoadingSkeleton(itemCount = 4)
                    }
                }

                filteredEntries.isEmpty() -> {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.padding(32.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Security,
                                contentDescription = null,
                                modifier = Modifier.size(44.dp),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f)
                            )
                            Text(
                                text = if (session.entries.isEmpty()) "Vault is empty" else "No matching entries",
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1
                            )
                            Text(
                                text = if (session.entries.isEmpty()) {
                                    "Tap + to add your first password or 2FA account."
                                } else {
                                    "Adjust your search query or clear the active filter."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }

                else -> {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        contentPadding = PaddingValues(top = 2.dp, bottom = 92.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        items(filteredEntries, key = { it.id }) { entry ->
                            VaultEntryCard(
                                entry = entry,
                                isPinned = entry.pinned,
                                tagName = entry.tag.ifBlank { null },
                                isSelectionMode = isSelectionMode,
                                isSelected = entry.id in selectedEntryIds,
                                totp = totpByEntryId[entry.id],
                                isCopying = copyingEntryId == entry.id,
                                waitingForTouch = session.waitingForBootTouch,
                                requireTouchDefault = requireTouchDefault,
                                onClick = {
                                    if (isSelectionMode) {
                                        onToggleEntrySelection(entry)
                                    } else {
                                        onEntryClick(entry)
                                    }
                                },
                                onLongClick = { onEntryLongPress(entry) },
                                onCopyPassword = { onCopyEntryPassword(entry) },
                                onCopyTotp = { onCopyEntryTotp(entry.id) },
                                onTriggerAutoType = { mode ->
                                    onTriggerAutoType(entry.id, mode, requireTouchDefault)
                                }
                            )
                        }
                    }
                }
            }
        }

        if (!isSelectionMode) {
            FloatingActionButton(
                onClick = onAddEntryClick,
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(18.dp)
                    .testTag("add_entry_fab")
            ) {
                Icon(Icons.Rounded.Add, contentDescription = "Add entry")
            }
        }
    }

    // Bulk Delete Confirmation & Progress Dialog
    if (confirmBulkDelete || bulkDeleteProgress != null) {
        val count = bulkDeleteProgress?.second ?: selectedEntryIds.size
        val noun = if (count == 1) "entry" else "entries"
        AlertDialog(
            onDismissRequest = {
                if (bulkDeleteProgress == null) confirmBulkDelete = false
            },
            title = {
                Text(
                    text = if (bulkDeleteProgress != null) {
                        "Deleting ${bulkDeleteProgress.first} / ${bulkDeleteProgress.second}..."
                    } else {
                        "Delete $count selected $noun?"
                    },
                    maxLines = 2
                )
            },
            text = {
                if (bulkDeleteProgress != null) {
                    val progress = (bulkDeleteProgress.first.toFloat() /
                        bulkDeleteProgress.second.coerceAtLeast(1).toFloat()).coerceIn(0f, 1f)
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Removing entries one by one from your ESP32-S3 vault.")
                        LinearProgressIndicator(
                            progress = { progress },
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(4.dp))
                        )
                    }
                } else {
                    Text("This permanently removes them from your ESP32-S3 vault.")
                }
            },
            confirmButton = {
                TextButton(
                    enabled = bulkDeleteProgress == null,
                    onClick = {
                        confirmBulkDelete = false
                        onBulkDeleteConfirm()
                    },
                    modifier = Modifier.testTag("confirm_bulk_delete_button")
                ) {
                    Text(
                        text = if (bulkDeleteProgress != null) "Deleting..." else "Delete",
                        color = if (bulkDeleteProgress == null) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        maxLines = 1,
                        softWrap = false
                    )
                }
            },
            dismissButton = {
                TextButton(
                    enabled = bulkDeleteProgress == null,
                    onClick = { confirmBulkDelete = false }
                ) {
                    Text("Cancel", maxLines = 1, softWrap = false)
                }
            }
        )
    }

    // Custom Tag Creation & Assignment Bottom Sheet
    if (tagSheetOpen && isSelectionMode) {
        val tagSheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        var newTagInput by remember { mutableStateOf("") }
        val normalizedInput = VaultOrganization.normalizeTagName(newTagInput)
        val isDuplicate = normalizedInput.isNotEmpty() &&
            allKnownTags.any { it.equals(normalizedInput, ignoreCase = true) }

        ModalBottomSheet(
            onDismissRequest = onDismissTagSheet,
            sheetState = tagSheetState,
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
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Assign Tag",
                    style = MaterialTheme.typography.headlineSmall,
                    maxLines = 1
                )
                Text(
                    text = "Tags are stored encrypted inside your ESP32-S3 vault.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                // Inline custom tag creation row
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = newTagInput,
                        onValueChange = { if (it.length <= VaultOrganization.MAX_TAG_LENGTH) newTagInput = it },
                        label = { Text("Create new tag", maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        singleLine = true,
                        isError = isDuplicate,
                        supportingText = if (isDuplicate) {
                            { Text("Tag already exists") }
                        } else {
                            { Text("${newTagInput.length}/${VaultOrganization.MAX_TAG_LENGTH}") }
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("create_tag_input")
                    )
                    Button(
                        onClick = {
                            if (onCreateAndAssignTag(newTagInput)) {
                                newTagInput = ""
                            }
                        },
                        enabled = normalizedInput.isNotEmpty() && !isDuplicate,
                        modifier = Modifier
                            .padding(top = 8.dp)
                            .heightIn(min = 48.dp)
                            .testTag("create_tag_add_button")
                    ) {
                        Text("Add", maxLines = 1, softWrap = false)
                    }
                }

                if (allKnownTags.isEmpty()) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "No custom tags yet. Create one above to organize your vault.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                } else {
                    allKnownTags.forEach { tagName ->
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surfaceContainer,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 50.dp)
                                .border(
                                    1.dp,
                                    MaterialTheme.colorScheme.outline.copy(alpha = 0.45f),
                                    RoundedCornerShape(12.dp)
                                )
                                .clickable { onAssignTag(tagName) }
                                .testTag("assign_tag_${tagName.lowercase()}")
                        ) {
                            Row(
                                modifier = Modifier.padding(start = 16.dp, end = 4.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Rounded.Label,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(12.dp))
                                Text(
                                    text = tagName,
                                    style = MaterialTheme.typography.titleSmall,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                IconButton(
                                    onClick = { onDeleteCustomTag(tagName) },
                                    modifier = Modifier
                                        .size(48.dp)
                                        .testTag("delete_tag_${tagName.lowercase()}")
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Delete,
                                        contentDescription = "Delete tag $tagName",
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                            }
                        }
                    }
                }

                if (anySelectedHasTag) {
                    OutlinedButton(
                        onClick = { onAssignTag(null) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("assign_tag_none")
                    ) {
                        Text("None (Clear tag)", maxLines = 1, softWrap = false)
                    }
                }
            }
        }
    }

    if (!isSelectionMode && (isLoadingDetail || selectedDetail != null)) {
        BackHandler(onBack = onCloseDetail)
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = onCloseDetail,
            sheetState = sheetState,
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        ) {
            if (isLoadingDetail || selectedDetail == null) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(36.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(28.dp), strokeWidth = 2.5.dp)
                        Text(
                            text = "Fetching entry from dongle...",
                            style = MaterialTheme.typography.bodyMedium,
                            maxLines = 1
                        )
                    }
                }
            } else {
                EntryDetailSheetContent(
                    detail = selectedDetail,
                    liveTotp = liveTotp,
                    waitingForBootTouch = session.waitingForBootTouch,
                    requireTouchDefault = requireTouchDefault,
                    winAltAutoType = winAltAutoType,
                    onToggleWinAltAutoType = onToggleWinAltAutoType,
                    onCopySensitive = onCopySensitive,
                    onCopyTotp = { onCopyEntryTotp(selectedDetail.id) },
                    onTriggerAutoType = onTriggerAutoType,
                    onEdit = { onEditEntryClick(selectedDetail) },
                    onDelete = { onDeleteEntry(selectedDetail.id) }
                )
            }
        }
    }
}

@Composable
private fun SelectionActionHeader(
    selectedCount: Int,
    allVisibleSelected: Boolean,
    allSelectedPinned: Boolean,
    isDeleting: Boolean,
    onClose: () -> Unit,
    onToggleSelectAll: () -> Unit,
    onPinClick: () -> Unit,
    onTagClick: () -> Unit,
    onDeleteClick: () -> Unit
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .border(
                1.dp,
                MaterialTheme.colorScheme.primary.copy(alpha = 0.55f),
                RoundedCornerShape(14.dp)
            )
            .testTag("selection_action_bar"),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        Column(modifier = Modifier.padding(horizontal = 6.dp, vertical = 6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(
                    onClick = onClose,
                    enabled = !isDeleting,
                    modifier = Modifier
                        .size(48.dp)
                        .testTag("selection_close_button")
                ) {
                    Icon(Icons.Rounded.Close, contentDescription = "Exit selection mode")
                }
                Text(
                    text = "$selectedCount selected",
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                TextButton(
                    onClick = onToggleSelectAll,
                    enabled = !isDeleting,
                    modifier = Modifier
                        .heightIn(min = 48.dp)
                        .testTag("selection_toggle_all_button")
                ) {
                    Text(
                        text = if (allVisibleSelected) "Deselect All" else "Select All",
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            HorizontalDivider(
                color = MaterialTheme.colorScheme.outlineVariant,
                modifier = Modifier.padding(horizontal = 8.dp)
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 6.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilledTonalButton(
                    onClick = onPinClick,
                    enabled = selectedCount > 0 && !isDeleting,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp)
                        .testTag("selection_pin_button")
                ) {
                    Icon(Icons.Rounded.PushPin, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text(
                        text = if (allSelectedPinned) "Unpin" else "Pin",
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                FilledTonalButton(
                    onClick = onTagClick,
                    enabled = selectedCount > 0 && !isDeleting,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp)
                        .testTag("selection_tag_button")
                ) {
                    Icon(Icons.AutoMirrored.Rounded.Label, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(5.dp))
                    Text("Tag", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                }
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = if (selectedCount > 0 && !isDeleting) {
                        MaterialTheme.colorScheme.errorContainer
                    } else {
                        MaterialTheme.colorScheme.surfaceContainer
                    },
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp)
                        .clip(RoundedCornerShape(999.dp))
                        .clickable(enabled = selectedCount > 0 && !isDeleting, onClick = onDeleteClick)
                        .testTag("selection_delete_button")
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Delete,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(Modifier.width(5.dp))
                        Text(
                            text = "Delete",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun VaultEntryCard(
    entry: VaultEntrySummary,
    isPinned: Boolean,
    tagName: String?,
    isSelectionMode: Boolean,
    isSelected: Boolean,
    totp: TotpResponse?,
    isCopying: Boolean,
    waitingForTouch: Boolean,
    requireTouchDefault: Boolean,
    onClick: () -> Unit,
    onLongClick: () -> Unit,
    onCopyPassword: () -> Unit,
    onCopyTotp: () -> Unit,
    onTriggerAutoType: (AutoTypeMode) -> Unit
) {
    val haptics = LocalHapticFeedback.current
    val borderColor = if (isSelected) {
        MaterialTheme.colorScheme.primary
    } else {
        MaterialTheme.colorScheme.outline.copy(alpha = 0.45f)
    }
    val borderWidth = if (isSelected) 1.5.dp else 1.dp
    val cardBg = if (isSelected) {
        MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.22f)
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .border(borderWidth, borderColor, RoundedCornerShape(16.dp))
            .clip(RoundedCornerShape(16.dp))
            .combinedClickable(
                onClick = onClick,
                onLongClick = {
                    haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                    onLongClick()
                }
            )
            .testTag("vault_entry_card_${entry.id}"),
        shape = RoundedCornerShape(16.dp),
        color = cardBg
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                if (isSelectionMode) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(CircleShape),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = if (isSelected) Icons.Rounded.CheckCircle else Icons.Outlined.Circle,
                            contentDescription = if (isSelected) "Selected" else "Not selected",
                            tint = if (isSelected) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                            modifier = Modifier.size(26.dp)
                        )
                    }
                } else {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.surfaceContainerHigh),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = entry.title.take(2).uppercase().ifBlank { "?" },
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.primary,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }

                Column(modifier = Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = entry.title,
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        if (isPinned) {
                            Icon(
                                imageVector = Icons.Rounded.PushPin,
                                contentDescription = "Pinned",
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier
                                    .size(14.dp)
                                    .testTag("entry_pin_badge_${entry.id}")
                            )
                        }
                        if (!tagName.isNullOrBlank()) {
                            Surface(
                                shape = RoundedCornerShape(6.dp),
                                color = MaterialTheme.colorScheme.secondaryContainer
                            ) {
                                Text(
                                    text = tagName,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                )
                            }
                        }
                    }
                    val secondary = entry.user.ifBlank { entry.domain }
                    if (secondary.isNotBlank()) {
                        Text(
                            text = secondary,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (entry.user.isNotBlank() && entry.domain.isNotBlank()) {
                        Text(
                            text = entry.domain,
                            fontFamily = JetBrainsMonoFontFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.secondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }

            // Inline Live 2FA Row with integrated Copy & Auto-Type 2FA icon buttons
            if (entry.hasTotp && !isSelectionMode) {
                val remaining = totp?.remainingSec ?: 0
                val barColor = when {
                    totp == null -> MaterialTheme.colorScheme.outlineVariant
                    remaining <= 5 -> LedCrimson
                    remaining <= 10 -> LedAmber
                    else -> MaterialTheme.colorScheme.primary
                }
                val formatted = totp?.code?.let { c ->
                    if (c.length == 6) "${c.substring(0, 3)} ${c.substring(3)}" else c
                } ?: "••• •••"

                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLowest
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 12.dp, end = 2.dp, top = 4.dp, bottom = 6.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = formatted,
                                fontFamily = JetBrainsMonoFontFamily,
                                fontWeight = FontWeight.Bold,
                                fontSize = 18.sp,
                                letterSpacing = 1.5.sp,
                                color = if (totp != null) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                                maxLines = 1,
                                softWrap = false,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                text = if (totp != null) "${remaining}s" else "…",
                                fontFamily = JetBrainsMonoFontFamily,
                                style = MaterialTheme.typography.labelSmall,
                                color = barColor,
                                maxLines = 1,
                                softWrap = false,
                                modifier = Modifier.padding(end = 2.dp)
                            )
                            IconButton(
                                onClick = onCopyTotp,
                                enabled = totp != null,
                                modifier = Modifier
                                    .size(48.dp)
                                    .testTag("card_copy_2fa_${entry.id}")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = "Copy 2FA code",
                                    modifier = Modifier.size(17.dp),
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            IconButton(
                                onClick = { onTriggerAutoType(AutoTypeMode.TOTP_ONLY) },
                                enabled = !waitingForTouch,
                                modifier = Modifier
                                    .size(48.dp)
                                    .testTag("card_type_2fa_${entry.id}")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Keyboard,
                                    contentDescription = "Auto-Type 2FA code",
                                    modifier = Modifier.size(18.dp),
                                    tint = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                        LinearProgressIndicator(
                            progress = { if (totp != null) (remaining / 30f).coerceIn(0f, 1f) else 0f },
                            color = barColor,
                            trackColor = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f),
                            strokeCap = StrokeCap.Round,
                            gapSize = 0.dp,
                            drawStopIndicator = {},
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(end = 10.dp)
                                .height(3.dp)
                                .clip(RoundedCornerShape(2.dp))
                        )
                    }
                }
            }

            // Single clean action row: Copy | Full | Pass (no orphan 2FA button!)
            if (!isSelectionMode) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    QuickActionPill(
                        label = if (isCopying) "Copying" else "Copy",
                        icon = Icons.Rounded.ContentCopy,
                        enabled = !isCopying,
                        onClick = onCopyPassword,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("card_copy_${entry.id}")
                    )
                    QuickActionPill(
                        label = "Full",
                        icon = Icons.Rounded.Keyboard,
                        enabled = !waitingForTouch,
                        highlighted = true,
                        onClick = { onTriggerAutoType(AutoTypeMode.USER_PASS_ENTER) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("card_type_full_${entry.id}")
                    )
                    QuickActionPill(
                        label = "Pass",
                        icon = Icons.Rounded.Password,
                        enabled = !waitingForTouch,
                        onClick = { onTriggerAutoType(AutoTypeMode.PASS_ONLY) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("card_type_pass_${entry.id}")
                    )
                }

                if (requireTouchDefault) {
                    Text(
                        text = "BOOT button confirmation enabled",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.tertiary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
private fun QuickActionPill(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    enabled: Boolean,
    highlighted: Boolean = false,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val bg = if (highlighted) {
        MaterialTheme.colorScheme.primaryContainer
    } else {
        MaterialTheme.colorScheme.surfaceContainerHigh
    }
    val fg = if (highlighted) {
        MaterialTheme.colorScheme.onPrimaryContainer
    } else {
        MaterialTheme.colorScheme.onSurface
    }
    Surface(
        modifier = modifier
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(10.dp))
            .clickable(enabled = enabled, onClick = onClick),
        shape = RoundedCornerShape(10.dp),
        color = if (enabled) bg else bg.copy(alpha = 0.45f)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = fg,
                modifier = Modifier.size(15.dp)
            )
            Spacer(Modifier.width(5.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                color = fg,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun EntryDetailSheetContent(
    detail: VaultEntryDetail,
    liveTotp: TotpResponse?,
    waitingForBootTouch: Boolean,
    requireTouchDefault: Boolean,
    winAltAutoType: Boolean,
    onToggleWinAltAutoType: () -> Unit,
    onCopySensitive: (String, String) -> Unit,
    onCopyTotp: () -> Unit,
    onTriggerAutoType: (entryId: Int, mode: AutoTypeMode, requireTouch: Boolean) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    var showPassword by remember(detail.id) { mutableStateOf(false) }
    var requireTouch by remember(detail.id, requireTouchDefault) { mutableStateOf(requireTouchDefault) }
    var confirmDelete by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp)
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = detail.title,
                    style = MaterialTheme.typography.headlineSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                val subtitle = listOf(detail.domain, detail.pkg)
                    .filter { it.isNotBlank() }
                    .joinToString(" · ")
                if (subtitle.isNotBlank()) {
                    Text(
                        text = subtitle,
                        fontFamily = JetBrainsMonoFontFamily,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.secondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            IconButton(
                onClick = onEdit,
                modifier = Modifier
                    .size(48.dp)
                    .testTag("detail_edit_button")
            ) {
                Icon(Icons.Rounded.Edit, contentDescription = "Edit entry")
            }
            IconButton(
                onClick = { confirmDelete = true },
                modifier = Modifier
                    .size(48.dp)
                    .testTag("detail_delete_button")
            ) {
                Icon(
                    Icons.Rounded.Delete,
                    contentDescription = "Delete entry",
                    tint = MaterialTheme.colorScheme.error
                )
            }
        }

        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f), RoundedCornerShape(16.dp)),
            shape = RoundedCornerShape(16.dp),
            color = MaterialTheme.colorScheme.surfaceContainer
        ) {
            Column(modifier = Modifier.padding(start = 16.dp, end = 6.dp, top = 8.dp, bottom = 8.dp)) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 52.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "USERNAME",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1
                        )
                        Text(
                            text = detail.user.ifBlank { "None" },
                            style = MaterialTheme.typography.bodyLarge,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    IconButton(
                        onClick = { onCopySensitive("Username", detail.user) },
                        enabled = detail.user.isNotBlank(),
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("copy_username_button")
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy username", modifier = Modifier.size(19.dp))
                    }
                }

                HorizontalDivider(
                    color = MaterialTheme.colorScheme.outlineVariant,
                    modifier = Modifier.padding(end = 10.dp)
                )

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 56.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "PASSWORD",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1
                        )
                        Text(
                            text = if (showPassword) detail.pass else "•".repeat(detail.pass.length.coerceIn(10, 18)),
                            fontFamily = JetBrainsMonoFontFamily,
                            style = MaterialTheme.typography.bodyLarge,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    IconButton(
                        onClick = { showPassword = !showPassword },
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("toggle_password_visibility_button")
                    ) {
                        Icon(
                            imageVector = if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                            contentDescription = if (showPassword) "Hide password" else "Show password",
                            modifier = Modifier.size(19.dp)
                        )
                    }
                    IconButton(
                        onClick = { onCopySensitive("Password", detail.pass) },
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("copy_password_button")
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy password", modifier = Modifier.size(19.dp))
                    }
                }
            }
        }

        if (detail.hasTotp) {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .border(
                        1.dp,
                        MaterialTheme.colorScheme.primary.copy(alpha = 0.4f),
                        RoundedCornerShape(16.dp)
                    )
                    .testTag("live_totp_card"),
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.25f)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, end = 6.dp, top = 12.dp, bottom = 12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = "2FA CODE",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary,
                            maxLines = 1
                        )
                        val formatted = liveTotp?.code?.let { c ->
                            if (c.length == 6) "${c.substring(0, 3)} ${c.substring(3)}" else c
                        } ?: "••• •••"
                        Text(
                            text = formatted,
                            fontFamily = JetBrainsMonoFontFamily,
                            fontWeight = FontWeight.Bold,
                            fontSize = 26.sp,
                            letterSpacing = 1.5.sp,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            softWrap = false,
                            modifier = Modifier.testTag("live_totp_code_text")
                        )
                    }
                    TotpCountdownRing(
                        remainingSeconds = liveTotp?.remainingSec ?: 30,
                        periodSeconds = 30
                    )
                    Spacer(Modifier.width(4.dp))
                    IconButton(
                        onClick = onCopyTotp,
                        enabled = liveTotp != null,
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("copy_totp_button")
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy 2FA code", modifier = Modifier.size(19.dp))
                    }
                }
            }
        }

        BootTouchPromptBanner(visible = waitingForBootTouch)

        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f), RoundedCornerShape(16.dp)),
            shape = RoundedCornerShape(16.dp),
            color = MaterialTheme.colorScheme.surfaceContainer
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "PC Auto-Type",
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = if (winAltAutoType) {
                            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerHigh
                        },
                        modifier = Modifier
                            .border(
                                1.dp,
                                if (winAltAutoType) {
                                    MaterialTheme.colorScheme.primary.copy(alpha = 0.4f)
                                } else {
                                    MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)
                                },
                                RoundedCornerShape(8.dp)
                            )
                            .clip(RoundedCornerShape(8.dp))
                            .clickable(onClick = onToggleWinAltAutoType)
                            .testTag("detail_toggle_win_alt_chip")
                    ) {
                        Text(
                            text = if (winAltAutoType) "Alt-Code (Win)" else "EN (US)",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (winAltAutoType) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                            maxLines = 1,
                            softWrap = false,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }

                Button(
                    onClick = { onTriggerAutoType(detail.id, AutoTypeMode.USER_PASS_ENTER, requireTouch) },
                    enabled = !waitingForBootTouch,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("autotype_full_button")
                ) {
                    Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Type Full Login", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilledTonalButton(
                        onClick = { onTriggerAutoType(detail.id, AutoTypeMode.USER_ONLY, requireTouch) },
                        enabled = !waitingForBootTouch && detail.user.isNotBlank(),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("autotype_user_button")
                    ) {
                        Icon(Icons.Rounded.Person, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Type User", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                    }

                    FilledTonalButton(
                        onClick = { onTriggerAutoType(detail.id, AutoTypeMode.PASS_ONLY, requireTouch) },
                        enabled = !waitingForBootTouch,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("autotype_pass_button")
                    ) {
                        Icon(Icons.Rounded.Password, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Type Pass", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                    }
                }

                if (detail.hasTotp) {
                    OutlinedButton(
                        onClick = { onTriggerAutoType(detail.id, AutoTypeMode.TOTP_ONLY, requireTouch) },
                        enabled = !waitingForBootTouch,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("autotype_totp_button")
                    ) {
                        Icon(Icons.Rounded.Pin, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Type 2FA Code", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                        Text(
                            text = "Require BOOT press",
                            style = MaterialTheme.typography.bodyMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "Optional confirmation on dongle",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Switch(
                        checked = requireTouch,
                        onCheckedChange = { requireTouch = it },
                        modifier = Modifier.testTag("autotype_require_touch_switch")
                    )
                }
            }
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Delete entry?") },
            text = {
                Text("Permanently remove \"${detail.title}\" from your ESP32-S3 vault?")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmDelete = false
                        onDelete()
                    }
                ) {
                    Text("Delete", color = MaterialTheme.colorScheme.error, maxLines = 1, softWrap = false)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) {
                    Text("Cancel", maxLines = 1, softWrap = false)
                }
            }
        )
    }
}
