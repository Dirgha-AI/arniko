package fixtures;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Config {
    private static final String DB_PASSWORD = "hunter2-tumbleweed";
    static String password() { return DB_PASSWORD; }
}
