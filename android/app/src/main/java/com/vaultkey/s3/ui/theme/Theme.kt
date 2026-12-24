package com.vaultkey.s3.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

private val VaultKeyDarkColorScheme = darkColorScheme(
    primary = LedEmeraldBright,
    onPrimary = Color(0xFF022C22),
    primaryContainer = LedEmeraldContainer,
    onPrimaryContainer = Color(0xFFA7F3D0),
    secondary = LedCobalt,
    onSecondary = Color(0xFF042436),
    secondaryContainer = LedCobaltContainer,
    onSecondaryContainer = Color(0xFFBAE6FD),
    tertiary = LedAmberBright,
    onTertiary = Color(0xFF2D1902),
    tertiaryContainer = LedAmberContainer,
    onTertiaryContainer = Color(0xFFFDE68A),
    error = LedCrimson,
    onError = Color(0xFFFFFFFF),
    errorContainer = LedCrimsonContainer,
    onErrorContainer = Color(0xFFFECDD3),
    background = ObsidianBase,
    onBackground = SlateTextPrimary,
    surface = ObsidianSurface,
    onSurface = SlateTextPrimary,
    surfaceVariant = ObsidianContainer,
    onSurfaceVariant = SlateTextSecondary,
    surfaceContainerLowest = ObsidianBase,
    surfaceContainerLow = ObsidianSurface,
    surfaceContainer = ObsidianContainer,
    surfaceContainerHigh = ObsidianContainerHigh,
    outline = ObsidianOutline,
    outlineVariant = Color(0xFF1F2B3A)
)

private val VaultKeyLightColorScheme = lightColorScheme(
    primary = LightEmeraldPrimary,
    onPrimary = Color.White,
    primaryContainer = LightEmeraldContainer,
    onPrimaryContainer = Color(0xFF064E3B),
    secondary = LightCobaltSecondary,
    onSecondary = Color.White,
    secondaryContainer = LightCobaltContainer,
    onSecondaryContainer = Color(0xFF0C4A6E),
    tertiary = LightAmberTertiary,
    onTertiary = Color.White,
    tertiaryContainer = LightAmberContainer,
    onTertiaryContainer = Color(0xFF78350F),
    error = Color(0xFFDC2626),
    onError = Color.White,
    errorContainer = Color(0xFFFEE2E2),
    onErrorContainer = Color(0xFF7F1D1D),
    background = LightBase,
    onBackground = LightTextPrimary,
    surface = LightSurface,
    onSurface = LightTextPrimary,
    surfaceVariant = LightContainer,
    onSurfaceVariant = LightTextSecondary,
    surfaceContainerLowest = LightSurface,
    surfaceContainerLow = LightBase,
    surfaceContainer = LightContainer,
    surfaceContainerHigh = LightContainerHigh,
    outline = LightOutline,
    outlineVariant = Color(0xFFE2E8F0)
)

val VaultKeyShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

@Composable
fun VaultKeyTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) VaultKeyDarkColorScheme else VaultKeyLightColorScheme
    MaterialTheme(
        colorScheme = colorScheme,
        typography = VaultKeyTypography,
        shapes = VaultKeyShapes,
        content = content
    )
}
