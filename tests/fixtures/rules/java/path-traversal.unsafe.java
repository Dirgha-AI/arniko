import javax.servlet.http.HttpServletRequest;
import java.io.File;

public class PathTraversalUnsafe {
    public File report(HttpServletRequest request) {
        String name = request.getParameter("file");
        return new File("/srv/reports", name);
    }
}
