package ingest

import io.ktor.server.application.*
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class Event(val kind: String)

suspend fun Application.ingest(call: ApplicationCall) {
    val event = Json.decodeFromString<Event>(call.receive<String>())
    call.respondText(event.kind)
}
