package commands

import io.ktor.server.application.*
import java.io.ObjectInputStream

suspend fun Application.command(call: ApplicationCall) {
    val request = ObjectInputStream(call.receiveStream()).use { it.readObject() }
    call.respondText(request.toString())
}
