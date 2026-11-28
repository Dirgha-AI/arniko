package fixtures;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import java.sql.Connection;
import java.sql.ResultSet;

public class Query extends HttpServlet {
    private Connection connection;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String id = request.getParameter("id");
        ResultSet rows = connection.createStatement().executeQuery("SELECT * FROM users WHERE id = '" + id + "'");
        while (rows.next()) response.getWriter().println("row");
    }
}
