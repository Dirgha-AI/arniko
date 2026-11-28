package manifest

import scala.xml.XML

object Manifest {
  // Reads the manifest this service ships with its own jar. The file is a
  // constant path and no request reaches it.
  def shipped: scala.xml.Elem = XML.load(getClass.getResourceAsStream("/manifest.xml"))
}
