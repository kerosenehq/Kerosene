package dev.kerosene.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val KeroseneAmber = Color(0xFFF59E0B)
val KeroseneAmberDark = Color(0xFFD97706)
val KeroseneObsidian = Color(0xFF0E1015)
val KeroseneSurface = Color(0xFF161922)
val KeroseneSurfaceHigh = Color(0xFF1F2432)
val KeroseneBorder = Color(0xFF2B3142)
val KeroseneText = Color(0xFFF3F4F6)
val KeroseneMuted = Color(0xFF9CA3AF)
val KeroseneDanger = Color(0xFFEF4444)
val KeroseneSuccess = Color(0xFF10B981)

private val KeroseneDarkColors = darkColorScheme(
    primary = KeroseneAmber,
    onPrimary = Color(0xFF11131A),
    primaryContainer = Color(0xFF3A2A0A),
    onPrimaryContainer = Color(0xFFFDE68A),
    secondary = Color(0xFF60A5FA),
    onSecondary = Color(0xFF0B1120),
    background = KeroseneObsidian,
    onBackground = KeroseneText,
    surface = KeroseneSurface,
    onSurface = KeroseneText,
    surfaceVariant = KeroseneSurfaceHigh,
    onSurfaceVariant = KeroseneMuted,
    outline = KeroseneBorder,
    error = KeroseneDanger,
    onError = Color.White,
)

@Composable
fun KeroseneTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = KeroseneDarkColors,
        content = content,
    )
}
