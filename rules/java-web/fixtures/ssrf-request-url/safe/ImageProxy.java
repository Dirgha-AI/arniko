import jakarta.servlet.http.HttpServletRequest;
import java.io.InputStream;
import java.net.URL;

final class ImageProxy {
    private static String resolve(String key) {
        switch (key) {
            case "avatars":
                return "https://cdn.example.com/avatars/";
            case "logos":
                return "https://cdn.example.com/logos/";
            default:
                return "https://cdn.example.com/avatars/";
        }
    }

    InputStream fetch(HttpServletRequest request) throws Exception {
        return new URL(resolve(request.getParameter("source"))).openStream();
    }
}
