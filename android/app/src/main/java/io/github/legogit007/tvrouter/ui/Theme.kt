package io.github.legogit007.tvrouter.ui

import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.tv.material3.MaterialTheme
import androidx.tv.material3.darkColorScheme

/**
 * TV Router's own dark scheme.
 *
 * Generated, not hand-picked, by branding/theme_colors.py: Material's colour
 * algorithm (material-color-utilities, Python port materialyoucolor 3.0.4, the
 * same code Material Theme Builder uses; Color system guide: "use the Material
 * Theme Builder"), variant Tonal Spot, dark, standard contrast, seeded from the
 * logo's deep teal #0E3B43 (the launcher icon's background) so the app and its
 * icon match. Tertiary is overridden with a green palette (HCT hue 150, chroma
 * 24, Tonal Spot's own tertiary chroma) and used only for "connected / all
 * clear" states; error stays Material's red for problems. Teal reads as calm and
 * trustworthy, green as "on / safe", red as "needs you" — always paired with
 * words or an icon (Color on TV: "avoid relying solely on color"). The logo's
 * amber isn't used here: next to a status it would read as a warning.
 *
 * Primary keeps the seed's hue at chroma 40 (Tonal Spot gives 26): it marks
 * live routes and what's switched on, which have to stand out from grey text
 * across a room. Surface is Material's surfaceContainer (tone 12), one step
 * above the background, for the panel on the right: depth from tone, with no
 * blur or shadow to draw on a 4K screen.
 *
 * WCAG contrast measured on these values: onBackground 14.3:1, onSurfaceVariant
 * 10.9:1, primary / tertiary / error text on background 10.9:1 and all four on
 * the panel ≥ 9.6:1, focused list items (inverseOnSurface on inverseSurface)
 * 10.2:1, every on*Container pair ≥ 7.2:1. Solid sRGB colours, dark background (Color on TV).
 * Roboto and the TV type scale stay the library defaults (Typography guide).
 */
private val TvRouterDark = darkColorScheme(
    primary = Color(0xFF76D4E7),
    onPrimary = Color(0xFF00363E),
    primaryContainer = Color(0xFF004E5A),
    onPrimaryContainer = Color(0xFFA3EEFF),
    inversePrimary = Color(0xFF006877),
    secondary = Color(0xFFB2CBD1),
    onSecondary = Color(0xFF1C3439),
    secondaryContainer = Color(0xFF334A50),
    onSecondaryContainer = Color(0xFFCDE7ED),
    tertiary = Color(0xFFAECFAD),
    onTertiary = Color(0xFF1A361E),
    tertiaryContainer = Color(0xFF304D33),
    onTertiaryContainer = Color(0xFFC9EBC7),
    background = Color(0xFF101415),
    onBackground = Color(0xFFDFE3E4),
    surface = Color(0xFF1C2021),
    onSurface = Color(0xFFDFE3E4),
    surfaceVariant = Color(0xFF3F484B),
    onSurfaceVariant = Color(0xFFBEC8CB),
    surfaceTint = Color(0xFF76D4E7),
    inverseSurface = Color(0xFFDFE3E4),
    inverseOnSurface = Color(0xFF2D3132),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6),
    // tv-material's names for Material's outline / outlineVariant.
    border = Color(0xFF889295),
    borderVariant = Color(0xFF3F484B),
    scrim = Color(0xFF000000)
)

@Composable
fun TvRouterTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = TvRouterDark, content = content)
}
