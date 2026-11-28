package convert

import io.ktor.server.application.*

suspend fun Application.convert(call: ApplicationCall) {
    val source = call.request.queryParameters["source"]!!
    Runtime.getRuntime().exec("convert $source /srv/thumbs/out.png")
    call.respondText("converted")
}
