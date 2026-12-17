package dev.oastxx.app.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val Ink = Color(0xFF0B0C0F)
private val InkSurface = Color(0xFF15171C)
private val InkRaised = Color(0xFF22252D)
private val InkLine = Color(0xFF343945)
private val PaperText = Color(0xFFF4F1EA)
private val PaperDim = Color(0xFFB7B2A8)
private val Amber = Color(0xFFF2B866)
private val AmberDeep = Color(0xFF3A2607)
private val AmberSoft = Color(0xFF3B2D19)
private val Mint = Color(0xFF8ED6C0)
private val Clay = Color(0xFFE8A08C)

private val Paper = Color(0xFFF7F2E8)
private val PaperSurface = Color(0xFFFFFCF6)
private val PaperRaised = Color(0xFFEDE5D7)
private val PaperLine = Color(0xFFD9CEBC)
private val InkText = Color(0xFF211D17)
private val InkDim = Color(0xFF6B6255)
private val AmberLight = Color(0xFF8C5516)
private val AmberLightSoft = Color(0xFFF3DFC0)
private val MintLight = Color(0xFF1F6B58)

private val OastDarkColors = darkColorScheme(
    primary = Amber,
    onPrimary = AmberDeep,
    primaryContainer = AmberSoft,
    onPrimaryContainer = Color(0xFFFFE1B8),
    secondary = Mint,
    onSecondary = Color(0xFF08251D),
    secondaryContainer = Color(0xFF1B3A32),
    onSecondaryContainer = Color(0xFFC5F2E2),
    tertiary = Clay,
    onTertiary = Color(0xFF35130C),
    background = Ink,
    onBackground = PaperText,
    surface = InkSurface,
    onSurface = PaperText,
    surfaceVariant = InkRaised,
    onSurfaceVariant = PaperDim,
    outline = InkLine,
    outlineVariant = Color(0xFF292D36),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
)

private val OastLightColors = lightColorScheme(
    primary = AmberLight,
    onPrimary = Color.White,
    primaryContainer = AmberLightSoft,
    onPrimaryContainer = Color(0xFF321A00),
    secondary = MintLight,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFD2F2E7),
    onSecondaryContainer = Color(0xFF0B352B),
    tertiary = Color(0xFF9A4738),
    onTertiary = Color.White,
    background = Paper,
    onBackground = InkText,
    surface = PaperSurface,
    onSurface = InkText,
    surfaceVariant = PaperRaised,
    onSurfaceVariant = InkDim,
    outline = PaperLine,
    outlineVariant = Color(0xFFE6DCCB),
    error = Color(0xFFBA1A1A),
    onError = Color.White,
)

private val OastTypography = Typography(
    displaySmall = TextStyle(
        fontFamily = FontFamily.Serif,
        fontWeight = FontWeight.Bold,
        fontSize = 38.sp,
        lineHeight = 44.sp,
        letterSpacing = (-0.6).sp,
    ),
    headlineSmall = TextStyle(
        fontFamily = FontFamily.Serif,
        fontWeight = FontWeight.Bold,
        fontSize = 26.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.3).sp,
    ),
    titleLarge = TextStyle(
        fontWeight = FontWeight.Bold,
        fontSize = 21.sp,
        lineHeight = 27.sp,
        letterSpacing = (-0.2).sp,
    ),
    titleMedium = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.sp,
    ),
    bodyLarge = TextStyle(
        fontSize = 16.sp,
        lineHeight = 24.sp,
    ),
    bodyMedium = TextStyle(
        fontSize = 14.sp,
        lineHeight = 21.sp,
    ),
    bodySmall = TextStyle(
        fontSize = 12.sp,
        lineHeight = 17.sp,
    ),
    labelLarge = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 18.sp,
    ),
    labelSmall = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 15.sp,
    ),
)

private val OastShapes = Shapes(
    extraSmall = RoundedCornerShape(10.dp),
    small = RoundedCornerShape(14.dp),
    medium = RoundedCornerShape(20.dp),
    large = RoundedCornerShape(28.dp),
    extraLarge = RoundedCornerShape(34.dp),
)

@Composable
fun OastTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) OastDarkColors else OastLightColors,
        typography = OastTypography,
        shapes = OastShapes,
        content = content,
    )
}