package client

import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLSession

val verifier = HostnameVerifier { hostname: String, session: SSLSession ->
    hostname == "api.internal" && session.peerCertificates.isNotEmpty()
}
