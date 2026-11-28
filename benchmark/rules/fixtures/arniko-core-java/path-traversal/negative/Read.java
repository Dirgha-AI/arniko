package fixtures;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import java.io.File;

public class Read extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        request.getParameter("name");
        File target = new File("/srv/reports/summary.txt");
        response.getWriter().println("read ok");
    }
}
