package com.vaultkey.s3.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CleaningServices
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material.icons.rounded.TouchApp
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vaultkey.s3.R
import com.vaultkey.s3.ui.theme.JetBrainsMonoFontFamily
import com.vaultkey.s3.ui.theme.LedAmber
import com.vaultkey.s3.ui.theme.LedCobalt
import com.vaultkey.s3.ui.theme.LedCrimson
import com.vaultkey.s3.ui.theme.LedEmerald
import com.vaultkey.s3.data.ClipboardCountdownState
import com.vaultkey.s3.data.VaultSessionSnapshot
import com.vaultkey.s3.protocol.LockState
import com.vaultkey.s3.transport.ConnectionState
import com.vaultkey.s3.transport.TransportType

enum class HardwareLedMode {
    RED_LOCKED,
    BLUE_CONNECTED_LOCKED,
    GREEN_UNLOCKED,
    AMBER_TOUCH_WAIT
}

fun VaultSessionSnapshot.ledMode(): HardwareLedMode = when {
    waitingForBootTouch -> HardwareLedMode.AMBER_TOUCH_WAIT
    !isConnected -> HardwareLedMode.RED_LOCKED
    lockState == LockState.UNLOCKED -> HardwareLedMode.GREEN_UNLOCKED
    else -> HardwareLedMode.BLUE_CONNECTED_LOCKED
}

/**
 * Mirrors PROTOCOL.md Section 5 onboard LED states visually in the companion UI.
 */
@Composable
fun HardwareLedIndicator(
    mode: HardwareLedMode,
    size: Dp = 8.dp,
    modifier: Modifier = Modifier
) {
    val ledColor = when (mode) {
        HardwareLedMode.RED_LOCKED -> LedCrimson
        HardwareLedMode.BLUE_CONNECTED_LOCKED -> LedCobalt
        HardwareLedMode.GREEN_UNLOCKED -> LedEmerald
        HardwareLedMode.AMBER_TOUCH_WAIT -> LedAmber
    }
    val shouldBlink = mode == HardwareLedMode.AMBER_TOUCH_WAIT || mode == HardwareLedMode.RED_LOCKED
    val transition = rememberInfiniteTransition(label = "led_pulse")
    val pulseAlpha by transition.animateFloat(
        initialValue = if (mode == HardwareLedMode.AMBER_TOUCH_WAIT) 0.25f else 0.55f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(
                durationMillis = if (mode == HardwareLedMode.AMBER_TOUCH_WAIT) 280 else 1200,
                easing = FastOutSlowInEasing
            ),
            repeatMode = RepeatMode.Reverse
        ),
        label = "led_alpha"
    )

    Box(
        modifier = modifier.size(size * 1.9f),
        contentAlignment = Alignment.Center
    ) {
        Box(
            modifier = Modifier
                .size(size * 1.8f)
                .alpha(if (shouldBlink) pulseAlpha * 0.30f else 0.24f)
                .clip(CircleShape)
                .background(ledColor)
        )
        Box(
            modifier = Modifier
                .size(size)
                .alpha(if (shouldBlink) pulseAlpha else 1f)
                .clip(CircleShape)
                .background(ledColor)
        )
    }
}

/**
 * Compact single-line status pill for the top app bar. Never wraps vertically.
 */
@Composable
fun ConnectionStatusBadge(
    session: VaultSessionSnapshot,
    modifier: Modifier = Modifier
) {
    val conn = session.connectionState
    val led = session.ledMode()
    val statusText = when {
        session.waitingForBootTouch -> "Press BOOT"
        conn is ConnectionState.Connected -> {
            val prefix = when (conn.transportType) {
                TransportType.BLE -> "BLE"
                TransportType.USB_OTG -> "USB"
                TransportType.DEBUG_MOCK -> "Mock"
            }
            val state = when (session.lockState) {
                LockState.UNLOCKED -> "Ready"
                LockState.UNINITIALIZED -> "Setup"
                LockState.LOCKED -> "Locked"
            }
            "$prefix · $state"
        }
        conn is ConnectionState.Connecting -> "Linking"
        conn is ConnectionState.Error -> "Error"
        else -> "Offline"
    }

    Surface(
        modifier = modifier
            .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.6f), RoundedCornerShape(999.dp)),
        shape = RoundedCornerShape(999.dp),
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            HardwareLedIndicator(mode = led, size = 7.dp)
            Text(
                text = statusText,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

/**
 * Circular countdown ring for modal detail TOTP codes.
 */
@Composable
fun TotpCountdownRing(
    remainingSeconds: Int,
    periodSeconds: Int = 30,
    ringSize: Dp = 44.dp,
    modifier: Modifier = Modifier
) {
    val progress = (remainingSeconds.toFloat() / periodSeconds.toFloat()).coerceIn(0f, 1f)
    val arcColor = when {
        remainingSeconds <= 5 -> LedCrimson
        remainingSeconds <= 10 -> LedAmber
        else -> MaterialTheme.colorScheme.primary
    }
    val trackColor = MaterialTheme.colorScheme.outlineVariant

    Box(
        modifier = modifier.size(ringSize),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.matchParentSize()) {
            val strokeWidth = 3.5.dp.toPx()
            drawArc(
                color = trackColor,
                startAngle = 0f,
                sweepAngle = 360f,
                useCenter = false,
                style = Stroke(width = strokeWidth, cap = StrokeCap.Round)
            )
            drawArc(
                color = arcColor,
                startAngle = -90f,
                sweepAngle = 360f * progress,
                useCenter = false,
                style = Stroke(width = strokeWidth, cap = StrokeCap.Round)
            )
        }
        Text(
            text = "${remainingSeconds}",
            fontFamily = JetBrainsMonoFontFamily,
            fontWeight = FontWeight.SemiBold,
            fontSize = 12.sp,
            color = arcColor,
            maxLines = 1,
            softWrap = false
        )
    }
}

@Composable
fun ClipboardClearBanner(
    countdown: ClipboardCountdownState?,
    onClearNow: () -> Unit,
    modifier: Modifier = Modifier
) {
    AnimatedVisibility(visible = countdown != null, modifier = modifier) {
        if (countdown != null) {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 4.dp)
                    .border(
                        1.dp,
                        MaterialTheme.colorScheme.secondary.copy(alpha = 0.35f),
                        RoundedCornerShape(12.dp)
                    )
                    .testTag("clipboard_countdown_banner"),
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.secondaryContainer
            ) {
                Column(modifier = Modifier.padding(start = 12.dp, end = 6.dp, top = 6.dp, bottom = 8.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.CleaningServices,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSecondaryContainer,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "${countdown.label} copied · ${countdown.remainingSeconds}s",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(
                            onClick = onClearNow,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("clear_clipboard_now_button")
                        ) {
                            Text("Clear", maxLines = 1, softWrap = false)
                        }
                    }
                    LinearProgressIndicator(
                        progress = {
                            (countdown.remainingSeconds.toFloat() / countdown.totalSeconds.toFloat()).coerceIn(0f, 1f)
                        },
                        color = MaterialTheme.colorScheme.secondary,
                        trackColor = MaterialTheme.colorScheme.onSecondaryContainer.copy(alpha = 0.16f),
                        strokeCap = StrokeCap.Round,
                        gapSize = 0.dp,
                        drawStopIndicator = {},
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(end = 6.dp)
                            .height(3.dp)
                            .clip(RoundedCornerShape(2.dp))
                    )
                }
            }
        }
    }
}

@Composable
fun BootTouchPromptBanner(
    visible: Boolean,
    message: String = "Tap BOOT within 10s to confirm Auto-Type.",
    modifier: Modifier = Modifier
) {
    AnimatedVisibility(visible = visible, modifier = modifier) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, LedAmber.copy(alpha = 0.7f), RoundedCornerShape(12.dp))
                .testTag("boot_touch_wait_banner"),
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.tertiaryContainer
        ) {
            Row(
                modifier = Modifier.padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                HardwareLedIndicator(mode = HardwareLedMode.AMBER_TOUCH_WAIT, size = 10.dp)
                Icon(
                    imageVector = Icons.Rounded.TouchApp,
                    contentDescription = "Press BOOT button",
                    tint = MaterialTheme.colorScheme.onTertiaryContainer,
                    modifier = Modifier.size(18.dp)
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Press BOOT button on dongle",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onTertiaryContainer,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = message,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onTertiaryContainer.copy(alpha = 0.85f)
                    )
                }
            }
        }
    }
}

@Composable
fun PcKeyboardLayoutReminder(modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(8.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Keyboard,
                contentDescription = null,
                modifier = Modifier.size(13.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = stringResource(R.string.pc_layout_reminder),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

/**
 * Calm pulsing shimmer skeleton displayed immediately after unlock while entries stream from ESP32-S3.
 */
@Composable
fun VaultLoadingSkeleton(
    itemCount: Int = 4,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "vault_shimmer")
    val alpha by transition.animateFloat(
        initialValue = 0.35f,
        targetValue = 0.75f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 750, easing = LinearEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "shimmer_alpha"
    )

    Column(
        modifier = modifier
            .fillMaxWidth()
            .testTag("vault_loading_skeleton"),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        repeat(itemCount) {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .border(
                        1.dp,
                        MaterialTheme.colorScheme.outline.copy(alpha = 0.35f),
                        RoundedCornerShape(16.dp)
                    ),
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainer
            ) {
                Column(
                    modifier = Modifier
                        .padding(14.dp)
                        .alpha(alpha),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.weight(1f)) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth(0.45f)
                                    .height(14.dp)
                                    .clip(RoundedCornerShape(4.dp))
                                    .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                            )
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth(0.65f)
                                    .height(10.dp)
                                    .clip(RoundedCornerShape(4.dp))
                                    .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                            )
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        repeat(3) {
                            Box(
                                modifier = Modifier
                                    .width(68.dp)
                                    .height(34.dp)
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                            )
                        }
                    }
                }
            }
        }
    }
}
