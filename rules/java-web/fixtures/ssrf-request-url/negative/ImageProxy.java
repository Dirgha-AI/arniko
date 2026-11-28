import jakarta.servlet.http.HttpServletRequest;
import java.io.InputStream;
import java.net.URL;

/**
 * The destination is a host from configuration; the request value names an
 * account and never reaches the URL. A rule that reports any non-literal URL —
 * which is what a grep for `new URL(` amounts to — reports this file.
 */
final class ImageProxy {
    private final String baseUrl;
    private final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(ImageProxy.class);

    ImageProxy(String baseUrl) {
        this.baseUrl = baseUrl;
    }

    InputStream fetch(HttpServletRequest request) throws Exception {
        String account = request.getParameter("account");
        log.info("fetching avatar for account {}", account);
        return new URL(baseUrl + "/avatars/default.png").openStream();
    }
}
