package theme

import kotlin.random.Random

// Picks the accent colour for a page. Nothing security-related depends on it.
fun accentIndex(paletteSize: Int): Int = Random.nextInt(paletteSize)
