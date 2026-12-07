package com.moon.vpn.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp

private val MoonDarkColorScheme = darkColorScheme(
    primary = LunarBlue,
    onPrimary = MidnightNavy,
    primaryContainer = ElevatedNavy,
    onPrimaryContainer = CrispWhite,
    secondary = SoftSkyBlue,
    onSecondary = MidnightNavy,
    secondaryContainer = DeepSlateSurface,
    onSecondaryContainer = MistText,
    background = MidnightNavy,
    onBackground = CrispWhite,
    surface = DeepSlateSurface,
    onSurface = CrispWhite,
    surfaceVariant = ElevatedNavy,
    onSurfaceVariant = MistText,
    outline = SubtleBorder,
    tertiary = AmberNotice,
    tertiaryContainer = AmberNoticeContainer
)

private val MoonShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(24.dp)
)

@Composable
fun ByMoonVpnTheme(
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = MoonDarkColorScheme,
        typography = MoonVpnTypography,
        shapes = MoonShapes,
        content = content
    )
}
