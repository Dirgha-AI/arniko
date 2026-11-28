package convert

import io.ktor.server.application.*

suspend fun Application.convert(call: ApplicationCall) {
    val name = call.request.queryParameters["file"]!!
    Runtime.getRuntime().exec("convert $name out.png")
}
