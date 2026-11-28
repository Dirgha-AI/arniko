package importjobs

import io.ktor.server.application.*
import io.ktor.server.response.*
import java.io.ObjectInputStream

suspend fun Application.importManifest(call: ApplicationCall) {
    val manifest = ObjectInputStream(call.receiveStream()).use { it.readObject() }
    call.respondText(manifest.toString())
}
