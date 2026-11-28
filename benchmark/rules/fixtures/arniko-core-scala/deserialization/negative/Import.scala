package importjobs

import java.io.{File, ObjectInputStream}

object Import {
  // Reads the state this process wrote at shutdown. The path is a constant and
  // no request can reach it.
  def loadState(): Any = {
    val stream = new ObjectInputStream(new File("/var/lib/queue/state.ser").toURI.toURL.openStream())
    stream.readObject()
  }
}
