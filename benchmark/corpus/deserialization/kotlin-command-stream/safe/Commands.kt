package commands

import io.ktor.server.application.*
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class Command(val name: String)

suspend fun Application.command(call: ApplicationCall) {
    val request = Json.decodeFromString<Command>(call.receive<String>())
    call.respondText(request.name)
}
