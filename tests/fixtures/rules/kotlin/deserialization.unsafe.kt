package ingest

import io.ktor.server.application.*
import java.io.ObjectInputStream

suspend fun Application.ingest(call: ApplicationCall) {
    val event = ObjectInputStream(call.receiveStream()).use { it.readObject() }
    call.respondText(event.toString())
}
