package dev.warpscout.desktop.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.warpscout.desktop.storage.DesignStyle
import dev.warpscout.desktop.storage.GlassTone
import dev.warpscout.desktop.storage.SoftTone
import dev.warpscout.desktop.storage.ThemeMode

/**
 * Полная палитра WilyScout Desktop — синхронизирована с WilyScout 1.10.51-beta2-r4
 * (`tools/design_palettes.py` и `design/mockup/designs.js`):
 *  • Премиум (по умолчанию) — тёмный, оранжевое свечение, неоновое кольцо;
 *  • Нежный — 6 пастельных оттенков с акварелью и скруглёнными карточками;
 *  • Стекло — 5 двухцветных неоновых сочетаний с матовыми стеклянными карточками;
 *  • Классический — прежний сдержанный облик.
 */
data class WarpSemanticColors(
    val ok: Color,
    val warn: Color,
    val error: Color,
    val off: Color,
    val accentOrange: Color,
    val surfaceLow: Color,
    val surfaceCard: Color,
    val surfaceHigh: Color,
    val isDark: Boolean = true,
    val designStyle: DesignStyle = DesignStyle.PREMIUM,
    val bg0: Color = Color(0xFF100E0C),
    val bg1: Color = Color(0xFF1B1612),
    val neonA: Color = Color(0xFFF97316),
    val neonB: Color = Color(0xFFFFB68A),
    val partner: Color = Color(0xFF38BDF8),
    val cardBg: Color = Color(0xCC1E1A16),
    val cardStroke: Color = Color(0x28FFB68A),
    val navBg: Color = Color(0xE8161310),
    val discA: Color = Color(0xFF28221D),
    val discB: Color = Color(0xFF171310),
    val ringOff: Color = Color(0xFF3C342D),
    val mapBg: Color = Color(0xFF15120F),
    val mapBlock: Color = Color(0xFF241F1A),
    val mapRoad: Color = Color(0x24FFB68A),
    val blue: Color = Color(0xFF60A5FA),
    val cardCornerDp: Dp = 18.dp
)

data class ResolvedDesignTheme(
    val colorScheme: ColorScheme,
    val semantic: WarpSemanticColors
)

private fun mix(a: Color, b: Color, t: Float): Color = lerp(a, b, t.coerceIn(0f, 1f))

/** Точная формула палитр из `tools/design_palettes.py` (1.10.51-beta2-r4). */
fun resolveDesignTheme(
    design: DesignStyle,
    softTone: SoftTone,
    glassTone: GlassTone,
    dark: Boolean
): ResolvedDesignTheme = when (design) {
    DesignStyle.CLASSIC -> buildClassicTheme(dark)
    DesignStyle.PREMIUM -> buildPremiumTheme(dark)
    DesignStyle.SOFT -> buildSoftTheme(softTone, dark)
    DesignStyle.GLASS -> buildGlassTheme(glassTone, dark)
}

private fun buildClassicTheme(dark: Boolean): ResolvedDesignTheme {
    return if (dark) {
        val scheme = darkColorScheme(
            primary = Color(0xFFFFB68A),
            onPrimary = Color(0xFF532200),
            primaryContainer = Color(0xFF763300),
            onPrimaryContainer = Color(0xFFFFDCC2),
            secondary = Color(0xFFCDC5BC),
            onSecondary = Color(0xFF342F2A),
            secondaryContainer = Color(0xFF4B453F),
            onSecondaryContainer = Color(0xFFE9E1D9),
            background = Color(0xFF14120F),
            onBackground = Color(0xFFE9E1D9),
            surface = Color(0xFF14120F),
            onSurface = Color(0xFFE9E1D9),
            surfaceVariant = Color(0xFF2B2724),
            onSurfaceVariant = Color(0xFFD3C8BE),
            outline = Color(0xFF9C8F84),
            outlineVariant = Color(0xFF4E453D),
            error = Color(0xFFFFB4AB),
            onError = Color(0xFF690005),
            errorContainer = Color(0xFF93000A),
            onErrorContainer = Color(0xFFFFDAD6)
        )
        ResolvedDesignTheme(
            colorScheme = scheme,
            semantic = WarpSemanticColors(
                ok = Color(0xFF7BD88F),
                warn = Color(0xFFD7BFA0),
                error = Color(0xFFFFB4AB),
                off = Color(0xFFB0B4BA),
                accentOrange = Color(0xFFF97316),
                surfaceLow = Color(0xFF1C1916),
                surfaceCard = Color(0xFF201D1A),
                surfaceHigh = Color(0xFF2B2724),
                isDark = true,
                designStyle = DesignStyle.CLASSIC,
                bg0 = Color(0xFF14120F),
                bg1 = Color(0xFF14120F),
                neonA = Color(0xFFF97316),
                neonB = Color(0xFFFFB68A),
                partner = Color(0xFF60A5FA),
                cardBg = Color(0xFF201D1A),
                cardStroke = Color(0x734E453D),
                navBg = Color(0xFF1C1916),
                discA = Color(0xFF282420),
                discB = Color(0xFF1B1815),
                ringOff = Color(0xFF3A342E),
                mapBg = Color(0xFF191613),
                mapBlock = Color(0xFF26221E),
                mapRoad = Color(0x28D3C8BE),
                blue = Color(0xFF60A5FA),
                cardCornerDp = 14.dp
            )
        )
    } else {
        val scheme = lightColorScheme(
            primary = Color(0xFFC2410C),
            onPrimary = Color(0xFFFFFFFF),
            primaryContainer = Color(0xFFFFDCC2),
            onPrimaryContainer = Color(0xFF3C1500),
            secondary = Color(0xFF54504B),
            onSecondary = Color(0xFFFFFFFF),
            secondaryContainer = Color(0xFFE9E1D9),
            onSecondaryContainer = Color(0xFF1F1B17),
            background = Color(0xFFFCF9F6),
            onBackground = Color(0xFF1C1B19),
            surface = Color(0xFFFCF9F6),
            onSurface = Color(0xFF1C1B19),
            surfaceVariant = Color(0xFFEFE7DF),
            onSurfaceVariant = Color(0xFF4E453D),
            outline = Color(0xFF80756B),
            outlineVariant = Color(0xFFD3C8BE),
            error = Color(0xFFB3261E),
            onError = Color(0xFFFFFFFF),
            errorContainer = Color(0xFFF9DEDC),
            onErrorContainer = Color(0xFF410E0B)
        )
        ResolvedDesignTheme(
            colorScheme = scheme,
            semantic = WarpSemanticColors(
                ok = Color(0xFF1B5E20),
                warn = Color(0xFF8D6E63),
                error = Color(0xFFB3261E),
                off = Color(0xFF5F6368),
                accentOrange = Color(0xFFC2410C),
                surfaceLow = Color(0xFFF9F4EF),
                surfaceCard = Color(0xFFF4EDE6),
                surfaceHigh = Color(0xFFEEE5DD),
                isDark = false,
                designStyle = DesignStyle.CLASSIC,
                bg0 = Color(0xFFFCF9F6),
                bg1 = Color(0xFFF6EFE8),
                neonA = Color(0xFFC2410C),
                neonB = Color(0xFFF97316),
                partner = Color(0xFF2563EB),
                cardBg = Color(0xFFF4EDE6),
                cardStroke = Color(0x88D3C8BE),
                navBg = Color(0xFFF9F4EF),
                discA = Color(0xFFFFFFFF),
                discB = Color(0xFFEEE5DD),
                ringOff = Color(0xFFD3C8BE),
                mapBg = Color(0xFFF4EDE6),
                mapBlock = Color(0xFFE5DBD0),
                mapRoad = Color(0xCCFFFFFF),
                blue = Color(0xFF2563EB),
                cardCornerDp = 14.dp
            )
        )
    }
}

private fun buildPremiumTheme(dark: Boolean): ResolvedDesignTheme {
    return if (dark) {
        val scheme = darkColorScheme(
            primary = Color(0xFFFF9F5A),
            onPrimary = Color(0xFF2D1200),
            primaryContainer = Color(0xFF5A2506),
            onPrimaryContainer = Color(0xFFFFDEC6),
            secondary = Color(0xFFD4C6BA),
            onSecondary = Color(0xFF2B241E),
            secondaryContainer = Color(0xFF332A22),
            onSecondaryContainer = Color(0xFFF3E9DF),
            background = Color(0xFF0E0C0A),
            onBackground = Color(0xFFF4ECE4),
            surface = Color(0xFF0E0C0A),
            onSurface = Color(0xFFF4ECE4),
            surfaceVariant = Color(0xFF221C17),
            onSurfaceVariant = Color(0xFFC7B8AA),
            outline = Color(0xFF8C7E71),
            outlineVariant = Color(0xFF3C332B),
            error = Color(0xFFFF7A7A),
            onError = Color(0xFF470006),
            errorContainer = Color(0xFF6E1419),
            onErrorContainer = Color(0xFFFFDAD8)
        )
        ResolvedDesignTheme(
            colorScheme = scheme,
            semantic = WarpSemanticColors(
                ok = Color(0xFF34D399),
                warn = Color(0xFFFBBF24),
                error = Color(0xFFFF6B6B),
                off = Color(0xFF9CA3AF),
                accentOrange = Color(0xFFF97316),
                surfaceLow = Color(0xFF15120F),
                surfaceCard = Color(0xD91A1612),
                surfaceHigh = Color(0xFF251F1A),
                isDark = true,
                designStyle = DesignStyle.PREMIUM,
                bg0 = Color(0xFF0D0B09),
                bg1 = Color(0xFF1A140F),
                neonA = Color(0xFFF97316),
                neonB = Color(0xFFFFB86C),
                partner = Color(0xFF38BDF8),
                cardBg = Color(0xD41B1612),
                cardStroke = Color(0x2BFFA45B),
                navBg = Color(0xEB13100D),
                discA = Color(0xFF261F19),
                discB = Color(0xFF14100D),
                ringOff = Color(0xFF3B3128),
                mapBg = Color(0xFF13100D),
                mapBlock = Color(0xFF211B16),
                mapRoad = Color(0x26FFA45B),
                blue = Color(0xFF38BDF8),
                cardCornerDp = 18.dp
            )
        )
    } else {
        val scheme = lightColorScheme(
            primary = Color(0xFFD95816),
            onPrimary = Color(0xFFFFFFFF),
            primaryContainer = Color(0xFFFFE1CC),
            onPrimaryContainer = Color(0xFF471800),
            secondary = Color(0xFF5D534B),
            onSecondary = Color(0xFFFFFFFF),
            secondaryContainer = Color(0xFFF0E5DA),
            onSecondaryContainer = Color(0xFF221C17),
            background = Color(0xFFFAF6F2),
            onBackground = Color(0xFF1C1713),
            surface = Color(0xFFFAF6F2),
            onSurface = Color(0xFF1C1713),
            surfaceVariant = Color(0xFFF0E7DE),
            onSurfaceVariant = Color(0xFF5D5248),
            outline = Color(0xFF93867A),
            outlineVariant = Color(0xFFDFD3C6),
            error = Color(0xFFCC2936),
            onError = Color(0xFFFFFFFF),
            errorContainer = Color(0xFFFFDAD9),
            onErrorContainer = Color(0xFF470007)
        )
        ResolvedDesignTheme(
            colorScheme = scheme,
            semantic = WarpSemanticColors(
                ok = Color(0xFF16803C),
                warn = Color(0xFFB45309),
                error = Color(0xFFCC2936),
                off = Color(0xFF6B7280),
                accentOrange = Color(0xFFE05A14),
                surfaceLow = Color(0xFFF7F0E8),
                surfaceCard = Color(0xE8FFFFFF),
                surfaceHigh = Color(0xFFEFE4D8),
                isDark = false,
                designStyle = DesignStyle.PREMIUM,
                bg0 = Color(0xFFFCF8F4),
                bg1 = Color(0xFFF5EAE0),
                neonA = Color(0xFFE05A14),
                neonB = Color(0xFFF59E0B),
                partner = Color(0xFF2563EB),
                cardBg = Color(0xDCFFFFFF),
                cardStroke = Color(0x28D95816),
                navBg = Color(0xEDFFFFFF),
                discA = Color(0xFFFFFFFF),
                discB = Color(0xFFF3E6DA),
                ringOff = Color(0xFFDECFC2),
                mapBg = Color(0xFFF5ECE3),
                mapBlock = Color(0xFFE6D8CA),
                mapRoad = Color(0xE6FFFFFF),
                blue = Color(0xFF2563EB),
                cardCornerDp = 18.dp
            )
        )
    }
}

private fun buildSoftTheme(tone: SoftTone, dark: Boolean): ResolvedDesignTheme {
    val p = Color(tone.pastelHex)
    val d = Color(tone.deepHex)
    val q = Color(tone.partnerHex)
    val white = Color.White
    val black = Color.Black

    return if (!dark) {
        val ink = mix(d, Color(0xFF1D1A26), 0.72f)
        val bg0 = mix(p, white, 0.90f)
        val bg1 = mix(p, white, 0.78f)
        val scheme = lightColorScheme(
            primary = d,
            onPrimary = white,
            primaryContainer = mix(p, white, 0.45f),
            onPrimaryContainer = mix(d, black, 0.35f),
            secondary = mix(d, black, 0.12f),
            onSecondary = white,
            secondaryContainer = mix(p, white, 0.55f),
            onSecondaryContainer = mix(d, black, 0.20f),
            background = bg0,
            onBackground = ink,
            surface = bg0,
            onSurface = ink,
            surfaceVariant = mix(p, white, 0.70f),
            onSurfaceVariant = mix(ink, white, 0.38f),
            outline = mix(ink, white, 0.58f),
            outlineVariant = mix(p, white, 0.35f),
            error = Color(0xFFC2415A),
            onError = white,
            errorContainer = Color(0xFFFCE4E9),
            onErrorContainer = Color(0xFF5A1021)
        )
        ResolvedDesignTheme(
            colorScheme = scheme,
            semantic = WarpSemanticColors(
                ok = Color(0xFF23865F),
                warn = Color(0xFFA86F24),
                error = Color(0xFFC2415A),
                off = mix(ink, white, 0.45f),
                accentOrange = d,
                surfaceLow = mix(p, white, 0.86f),
                surfaceCard = white.copy(alpha = 0.82f),
                surfaceHigh = mix(p, white, 0.72f),
                isDark = false,
                designStyle = DesignStyle.SOFT,
                bg0 = bg0,
                bg1 = bg1,
                neonA = p,
                neonB = q,
                partner = q,
                cardBg = white.copy(alpha = 0.82f),
                cardStroke = d.copy(alpha = 0.16f),
                navBg = white.copy(alpha = 0.88f),
                discA = white,
                discB = mix(p, white, 0.55f),
                ringOff = mix(p, white, 0.35f),
                mapBg = mix(p, white, 0.82f),
                mapBlock = mix(p, white, 0.48f),
                mapRoad = white.copy(alpha = 0.92f),
                blue = Color(0xFF5B93D1),
                cardCornerDp = 22.dp
            )
        )
    } else {
        val bg = mix(d, Color(0xFF15131C), 0.82f)
        val bg1 = mix(d, Color(0xFF1C1A26), 0.72f)
        val onSurf = mix(p, white, 0.82f)
        val scheme = darkColorScheme(
            primary = p,
            onPrimary = Color(0xFF221F2B),
            primaryContainer = mix(d, bg, 0.55f),
            onPrimaryContainer = mix(p, white, 0.50f),
            secondary = mix(p, d, 0.35f),
            onSecondary = Color(0xFF221F2B),
            secondaryContainer = mix(p, bg, 0.82f),
            onSecondaryContainer = mix(p, white, 0.30f),
            background = bg,
            onBackground = onSurf,
            surface = bg,
            onSurface = onSurf,
            surfaceVariant = mix(bg, p, 0.12f),
            onSurfaceVariant = mix(p, Color(0xFFA7A2B4), 0.70f),
            outline = mix(p, Color(0xFF6F6A7C), 0.75f),
            outlineVariant = mix(bg, p, 0.22f),
            error = Color(0xFFF28B9A),
            onError = Color(0xFF470A16),
            errorContainer = Color(0xFF611C28),
            onErrorContainer = Color(0xFFFFD9DE)
        )
        ResolvedDesignTheme(
            colorScheme = scheme,
            semantic = WarpSemanticColors(
                ok = Color(0xFF7DE0AE),
                warn = Color(0xFFF2CC8F),
                error = Color(0xFFF28B9A),
                off = Color(0xFFA7A2B4),
                accentOrange = p,
                surfaceLow = mix(bg, white, 0.04f),
                surfaceCard = white.copy(alpha = 0.07f),
                surfaceHigh = mix(bg, white, 0.11f),
                isDark = true,
                designStyle = DesignStyle.SOFT,
                bg0 = bg,
                bg1 = bg1,
                neonA = p,
                neonB = q,
                partner = q,
                cardBg = white.copy(alpha = 0.07f),
                cardStroke = white.copy(alpha = 0.12f),
                navBg = bg.copy(alpha = 0.92f),
                discA = mix(bg, p, 0.14f),
                discB = mix(bg, black, 0.15f),
                ringOff = mix(bg, p, 0.24f),
                mapBg = mix(bg, black, 0.20f),
                mapBlock = mix(bg, p, 0.16f),
                mapRoad = p.copy(alpha = 0.18f),
                blue = Color(0xFF9CC3F2),
                cardCornerDp = 22.dp
            )
        )
    }
}

private fun buildGlassTheme(tone: GlassTone, dark: Boolean): ResolvedDesignTheme {
    val a = Color(tone.neonAHex)
    val b = Color(tone.neonBHex)
    val la = Color(tone.lightAHex)
    val lb = Color(tone.lightBHex)
    val white = Color.White
    val black = Color.Black

    return if (dark) {
        val scheme = darkColorScheme(
            primary = a,
            onPrimary = Color(0xFF0A0A16),
            primaryContainer = mix(a, Color(0xFF07070D), 0.78f),
            onPrimaryContainer = mix(a, white, 0.55f),
            secondary = b,
            onSecondary = Color(0xFF0A0A16),
            secondaryContainer = mix(a, Color(0xFF0E0D1A), 0.84f),
            onSecondaryContainer = mix(a, white, 0.45f),
            background = Color(0xFF07070D),
            onBackground = Color(0xFFF3F4FF),
            surface = Color(0xFF07070D),
            onSurface = Color(0xFFF3F4FF),
            surfaceVariant = Color(0xFF1C1C30),
            onSurfaceVariant = Color(0xFFAAB0CC),
            outline = Color(0xFF6F7594),
            outlineVariant = Color(0xFF2A2B40),
            error = Color(0xFFFF5470),
            onError = Color(0xFF3E0010),
            errorContainer = Color(0xFF661026),
            onErrorContainer = Color(0xFFFFD6DF)
        )
        ResolvedDesignTheme(
            colorScheme = scheme,
            semantic = WarpSemanticColors(
                ok = Color(0xFF3DFFB0),
                warn = Color(0xFFFFC857),
                error = Color(0xFFFF5470),
                off = Color(0xFF8B91B0),
                accentOrange = a,
                surfaceLow = Color(0xFF10101C),
                surfaceCard = white.copy(alpha = 0.075f),
                surfaceHigh = Color(0xFF1A1A2E),
                isDark = true,
                designStyle = DesignStyle.GLASS,
                bg0 = Color(0xFF07070D),
                bg1 = Color(0xFF0E0D1A),
                neonA = a,
                neonB = b,
                partner = b,
                cardBg = white.copy(alpha = 0.075f),
                cardStroke = white.copy(alpha = 0.17f),
                navBg = Color(0xCC0E0E1C),
                discA = white.copy(alpha = 0.14f),
                discB = white.copy(alpha = 0.03f),
                ringOff = white.copy(alpha = 0.22f),
                mapBg = Color(0xFF090913),
                mapBlock = Color(0xFF16162A),
                mapRoad = b.copy(alpha = 0.20f),
                blue = b,
                cardCornerDp = 18.dp
            )
        )
    } else {
        val scheme = lightColorScheme(
            primary = la,
            onPrimary = white,
            primaryContainer = mix(a, white, 0.78f),
            onPrimaryContainer = mix(la, black, 0.45f),
            secondary = lb,
            onSecondary = white,
            secondaryContainer = mix(a, white, 0.84f),
            onSecondaryContainer = mix(la, black, 0.30f),
            background = Color(0xFFEEF0F9),
            onBackground = Color(0xFF13152B),
            surface = Color(0xFFEEF0F9),
            onSurface = Color(0xFF13152B),
            surfaceVariant = Color(0xFFE1E4F2),
            onSurfaceVariant = Color(0xFF50567A),
            outline = Color(0xFF8A90AE),
            outlineVariant = Color(0xFFCDD2E6),
            error = Color(0xFFE11D48),
            onError = white,
            errorContainer = Color(0xFFFFDCE5),
            onErrorContainer = Color(0xFF540018)
        )
        ResolvedDesignTheme(
            colorScheme = scheme,
            semantic = WarpSemanticColors(
                ok = Color(0xFF0E9F6E),
                warn = Color(0xFFD97706),
                error = Color(0xFFE11D48),
                off = Color(0xFF6B7290),
                accentOrange = la,
                surfaceLow = Color(0xFFF5F6FC),
                surfaceCard = white.copy(alpha = 0.74f),
                surfaceHigh = Color(0xFFE1E4F2),
                isDark = false,
                designStyle = DesignStyle.GLASS,
                bg0 = Color(0xFFEEF0F9),
                bg1 = Color(0xFFE3E6F5),
                neonA = la,
                neonB = lb,
                partner = lb,
                cardBg = white.copy(alpha = 0.74f),
                cardStroke = Color(0x1E1E285A),
                navBg = white.copy(alpha = 0.86f),
                discA = white.copy(alpha = 0.88f),
                discB = white.copy(alpha = 0.38f),
                ringOff = Color(0x281E285A),
                mapBg = Color(0xFFE8EBF7),
                mapBlock = Color(0xFFD5DAF0),
                mapRoad = white.copy(alpha = 0.94f),
                blue = lb,
                cardCornerDp = 18.dp
            )
        )
    }
}

/**
 * Десктопная типографика: чёткая и читаемая на мониторах Windows ClearType и Linux FreeType,
 * с табличными цифрами (`tnum`) для пинга, скорости и IP-адресов.
 */
private val DesktopTypography = Typography(
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 21.sp,
        lineHeight = 27.sp,
        letterSpacing = (-0.2).sp
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 18.sp,
        lineHeight = 24.sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.5.sp,
        lineHeight = 21.sp
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 13.5.sp,
        lineHeight = 19.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.5.sp,
        lineHeight = 21.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 13.5.sp,
        lineHeight = 19.5.sp
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.2.sp,
        lineHeight = 17.5.sp
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 13.5.sp,
        lineHeight = 18.sp,
        fontFeatureSettings = "tnum"
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        fontFeatureSettings = "tnum"
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 15.sp,
        fontFeatureSettings = "tnum"
    )
)

val LocalWarpColors = staticCompositionLocalOf { buildPremiumTheme(dark = true).semantic }

@Composable
fun WarpScoutTheme(
    mode: ThemeMode,
    designStyle: DesignStyle = DesignStyle.PREMIUM,
    softTone: SoftTone = SoftTone.LAVENDER,
    glassTone: GlassTone = GlassTone.CYBER,
    uiScale: Float = 1.0f,
    content: @Composable () -> Unit
) {
    val isDark = when (mode) {
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }
    val resolved = resolveDesignTheme(designStyle, softTone, glassTone, isDark)
    val baseDensity = LocalDensity.current
    val scale = uiScale.coerceIn(0.70f, 2.00f)
    val scaledDensity = Density(
        density = baseDensity.density * scale,
        fontScale = baseDensity.fontScale * scale
    )
    CompositionLocalProvider(
        LocalWarpColors provides resolved.semantic,
        LocalDensity provides scaledDensity
    ) {
        MaterialTheme(
            colorScheme = resolved.colorScheme,
            typography = DesktopTypography
        ) {
            // Задаём корневой LocalContentColor явно: в Material 3 сам MaterialTheme его не
            // переопределяет (остаётся Color.Black), из-за чего внутри DesignBackdrop и полупрозрачных
            // Surface(color = warp.cardBg) тексты без явного color становились чёрными в тёмной теме.
            CompositionLocalProvider(
                LocalContentColor provides resolved.colorScheme.onSurface,
                content = content
            )
        }
    }
}
