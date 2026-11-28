package fixtures;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Exec extends HttpServlet {
    private static final java.util.logging.Logger log = java.util.logging.Logger.getLogger("fixtures");

    // The request parameter used to be concatenated here. It is now only logged.
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String tool = request.getParameter("tool");
        log.info("convert requested");
        Runtime.getRuntime().exec("/usr/bin/convert --version");
    }
}
