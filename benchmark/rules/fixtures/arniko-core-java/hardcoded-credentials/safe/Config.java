package fixtures;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Config {
    private static final String DB_PASSWORD = System.getenv("DB_PASSWORD");
    static String password() { return DB_PASSWORD; }
}
