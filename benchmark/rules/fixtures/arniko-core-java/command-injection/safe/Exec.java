package fixtures;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import java.util.Set;

public class Exec extends HttpServlet {
    private static final Set<String> ALLOWED = Set.of("identify", "thumbnail");

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String tool = request.getParameter("tool");
        if (!ALLOWED.contains(tool)) throw new IllegalArgumentException("unknown tool");
        String command;
        switch (tool) {
            case "identify": command = "identify"; break;
            default: command = "thumbnail";
        }
        Runtime.getRuntime().exec(new String[] { "/usr/bin/convert", command });
    }
}
