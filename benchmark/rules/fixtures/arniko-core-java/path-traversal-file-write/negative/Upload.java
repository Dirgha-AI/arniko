package fixtures;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.FileOutputStream;

public class Upload extends HttpServlet {
    private static final String[] REPORTS = {"daily", "weekly"};

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        int index = Integer.parseInt(request.getParameter("report"));
        // The name comes from a fixed table; the request value only picks a row.
        String reportName = REPORTS[index];
        try (FileOutputStream out = new FileOutputStream(reportRoot + reportName + ".csv")) {
            out.write(reportName.getBytes());
        }
    }

    private String reportRoot = "/srv/reports/";
}
