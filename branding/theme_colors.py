"""Prints the app's dark colour scheme (ui/Theme.kt) and its WCAG contrast ratios.

Material's colour algorithm, through materialyoucolor (the Python port of
material-color-utilities, the code Material Theme Builder uses), pinned:

    python3 -m venv /tmp/mcu && /tmp/mcu/bin/pip install materialyoucolor==3.0.4
    /tmp/mcu/bin/python branding/theme_colors.py

Variant Tonal Spot, dark, standard contrast. Palettes come from the 2025 spec
and each role's tone from the 2021 spec: this is the method the original scheme
was made with (it reproduces every colour of the previous Theme.kt from its
seed, #A8C7FA). Three things are set on top of it: primary keeps the seed's
hue at a higher chroma, so a live route stands out from grey text across a
room; tertiary is a fixed green palette, used only for "connected / all clear"
states; and surface, the right-hand panel, is Material's surfaceContainer, one
step lighter than the background.
"""
from materialyoucolor.dynamiccolor.dynamic_scheme import DynamicScheme
from materialyoucolor.dynamiccolor.material_dynamic_colors import MaterialDynamicColors
from materialyoucolor.dynamiccolor.variant import Variant
from materialyoucolor.hct.hct import Hct
from materialyoucolor.palettes.tonal_palette import TonalPalette
from materialyoucolor.scheme.scheme_tonal_spot import SchemeTonalSpot

SEED = 0xFF0E3B43          # the logo's background colour (branding/LogoGeometry.swift, bgHex)
PRIMARY_CHROMA = 40.0      # Tonal Spot gives 26 here, which reads as grey from the sofa
TERTIARY = (150.0, 24.0)   # HCT hue and chroma of the green "connected" palette

# (Theme.kt name, material-color-utilities name). tv-material calls Material's
# outline / outlineVariant border / borderVariant.
ROLES = [
    ("primary", "primary"), ("onPrimary", "onPrimary"),
    ("primaryContainer", "primaryContainer"), ("onPrimaryContainer", "onPrimaryContainer"),
    ("inversePrimary", "inversePrimary"),
    ("secondary", "secondary"), ("onSecondary", "onSecondary"),
    ("secondaryContainer", "secondaryContainer"), ("onSecondaryContainer", "onSecondaryContainer"),
    ("tertiary", "tertiary"), ("onTertiary", "onTertiary"),
    ("tertiaryContainer", "tertiaryContainer"), ("onTertiaryContainer", "onTertiaryContainer"),
    ("background", "background"), ("onBackground", "onBackground"),
    ("surface", "surfaceContainer"), ("onSurface", "onSurface"),
    ("surfaceVariant", "surfaceVariant"), ("onSurfaceVariant", "onSurfaceVariant"),
    ("surfaceTint", "surfaceTint"),
    ("inverseSurface", "inverseSurface"), ("inverseOnSurface", "inverseOnSurface"),
    ("error", "error"), ("onError", "onError"),
    ("errorContainer", "errorContainer"), ("onErrorContainer", "onErrorContainer"),
    ("border", "outline"), ("borderVariant", "outlineVariant"),
    ("scrim", "scrim"),
]


def scheme(seed: int) -> dict:
    hct = Hct.from_int(seed)
    palettes = SchemeTonalSpot(hct, True, 0.0, spec_version="2025")
    s = DynamicScheme(
        hct, Variant.TONAL_SPOT, 0.0, True, spec_version="2021",
        primary_palette=TonalPalette.from_hue_and_chroma(hct.hue, PRIMARY_CHROMA),
        secondary_palette=palettes.secondary_palette,
        tertiary_palette=TonalPalette.from_hue_and_chroma(*TERTIARY),
        neutral_palette=palettes.neutral_palette,
        neutral_variant_palette=palettes.neutral_variant_palette,
    )
    colors = MaterialDynamicColors(spec="2021")
    return {name: getattr(colors, mcu).get_argb(s) & 0xFFFFFF for name, mcu in ROLES}


def luminance(rgb: int) -> float:
    def lin(c: int) -> float:
        c = c / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * lin(rgb >> 16 & 255) + 0.7152 * lin(rgb >> 8 & 255) + 0.0722 * lin(rgb & 255)


def contrast(a: int, b: int) -> float:
    la, lb = sorted((luminance(a), luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


if __name__ == "__main__":
    c = scheme(SEED)
    for name, _ in ROLES:
        print(f"    {name} = Color(0xFF{c[name]:06X}),")
    pairs = [
        ("onBackground on background", "onBackground", "background"),
        ("onSurfaceVariant on background", "onSurfaceVariant", "background"),
        ("primary on background", "primary", "background"),
        ("tertiary on background", "tertiary", "background"),
        ("error on background", "error", "background"),
        ("onSurface on surface", "onSurface", "surface"),
        ("onSurfaceVariant on surface", "onSurfaceVariant", "surface"),
        ("primary on surface", "primary", "surface"),
        ("tertiary on surface", "tertiary", "surface"),
        ("error on surface", "error", "surface"),
        ("inverseOnSurface on inverseSurface", "inverseOnSurface", "inverseSurface"),
        ("onPrimaryContainer on primaryContainer", "onPrimaryContainer", "primaryContainer"),
        ("onSecondaryContainer on secondaryContainer", "onSecondaryContainer", "secondaryContainer"),
        ("onTertiaryContainer on tertiaryContainer", "onTertiaryContainer", "tertiaryContainer"),
        ("onErrorContainer on errorContainer", "onErrorContainer", "errorContainer"),
        ("onPrimary on primary", "onPrimary", "primary"),
    ]
    print()
    for label, fg, bg in pairs:
        print(f"{label}: {contrast(c[fg], c[bg]):.1f}:1")
