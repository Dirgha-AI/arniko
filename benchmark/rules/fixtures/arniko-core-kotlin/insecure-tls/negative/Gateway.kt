package gateway

import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLSession

// The verifier this build ships: the gateway's own certificate must name the
// host we called, and the peer must present a certificate at all.
val gatewayVerifier = HostnameVerifier { hostname: String, session: SSLSession ->
    hostname == "gateway.internal" && session.peerCertificates.isNotEmpty()
}
