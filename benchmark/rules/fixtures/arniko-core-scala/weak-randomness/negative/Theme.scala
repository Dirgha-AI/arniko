package theme

import scala.util.Random

object Theme {
  // Picks the accent colour for a page. Nothing security-related depends on it.
  def accentIndex(paletteSize: Int): Int = Random.nextInt(paletteSize)
}
