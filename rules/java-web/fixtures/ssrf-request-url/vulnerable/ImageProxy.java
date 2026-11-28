import jakarta.servlet.http.HttpServletRequest;
import java.io.InputStream;
import java.net.URL;

final class ImageProxy {
    InputStream fetch(HttpServletRequest request) throws Exception {
        String source = request.getParameter("source");
        return new URL(source).openStream();
    }
}
