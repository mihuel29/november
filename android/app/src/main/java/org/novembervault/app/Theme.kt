package org.novembervault.app

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color

internal val palette = darkColorScheme(
    background = Color(0xFF0C1119), onBackground = Color(0xFFF4F7FC),
    surface = Color(0xFF141D29), onSurface = Color(0xFFF4F7FC),
    surfaceVariant = Color(0xFF202E40), onSurfaceVariant = Color(0xFFBCCADC),
    surfaceDim = Color(0xFF101722), surfaceBright = Color(0xFF344456),
    surfaceContainerLowest = Color(0xFF090E15), surfaceContainerLow = Color(0xFF121B26),
    surfaceContainer = Color(0xFF182332), surfaceContainerHigh = Color(0xFF1D2939),
    surfaceContainerHighest = Color(0xFF253549),
    primary = Color(0xFF65E2BF), onPrimary = Color(0xFF08251F),
    primaryContainer = Color(0xFF163C36), onPrimaryContainer = Color(0xFFA2F7DC),
    secondary = Color(0xFF99CCFF), onSecondary = Color(0xFF0E263F),
    secondaryContainer = Color(0xFF164339), onSecondaryContainer = Color(0xFFA2F7DC),
    outline = Color(0xFF889DB6), outlineVariant = Color(0xFF35465C),
    error = Color(0xFFFFB4B5), onError = Color(0xFF520D1C),
    errorContainer = Color(0xFF47212C), onErrorContainer = Color(0xFFFFD9DB)
)

@Composable
internal fun NovemberTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = palette) {
        // A painted Box alone leaves LocalContentColor at Compose's default black.
        Surface(Modifier.fillMaxSize(), color = palette.background, contentColor = palette.onBackground) {
            Box(Modifier.fillMaxSize().safeDrawingPadding().imePadding()) { content() }
        }
    }
}
