package importjobs

import java.io.File
import java.io.ObjectInputStream

// Reads the state this process wrote at shutdown. The file path is a constant
// and no request can reach it.
fun loadState(): Any? =
    ObjectInputStream(File("/var/lib/queue/state.ser").inputStream()).use { it.readObject() }
